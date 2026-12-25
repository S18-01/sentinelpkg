package analyzer

import (
	"path/filepath"
	"regexp"
	"strings"
)

// The same text means different things in different places. `curl x | sh` in a
// comment, in a printed hint or in a test case is something the package talks
// about; in a setup.py it is something the package does. This file decides which
// of the two a match is. Everything here can only lower a match that runs nowhere:
// decoded-code execution, install-time code and startup hooks are never lowered.

var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "testdata": true, "fixtures": true, "spec": true, "specs": true,
	"e2e": true, "benchmarks": true, "examples": true,
}

var testFile = regexp.MustCompile(`(?i)^(test_.*\.py|.*_test\.(py|go)|conftest\.py|.*\.(test|spec)\.[cm]?[jt]sx?)$`)

// isTest reports files that exist to test or demonstrate the package.
func isTest(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, d := range parts[:len(parts)-1] {
		if testDirs[strings.ToLower(d)] {
			return true
		}
	}
	return testFile.MatchString(parts[len(parts)-1])
}

// loadsTests finds shipped code that imports, opens or runs something in a test
// folder. When it does, that folder is part of the program and counts in full:
// otherwise "move the payload to tests/" would be a way past the scanner.
var loadsTests = regexp.MustCompile(`(?m)^\s*(from|import)\s+\.*(\w+\.)*(tests?|testdata|fixtures|specs?|e2e|benchmarks|examples)\b` +
	`|\b(require|import|from|open\w*|readFile\w*|run\w*|exec\w*|spawn\w*|Popen|call|system|node|python3?|sh|bash)\b[\s(\[]*["']?[^"'\n;,]{0,40}["']?[^"'\n;,\s]*\b_{0,2}(tests?|testdata|fixtures|specs?|e2e|benchmarks|examples)_{0,2}[/\\]\w`)

func isCode(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".py", ".pyw", ".pth", ".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".rb", ".pl":
		return true
	}
	return false
}

func isScript(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".js", ".cjs", ".mjs", ".py":
		return true
	}
	return false
}

// isComment reports a line that is only a comment in the file's own language.
func isComment(rel, line string) bool {
	line = strings.TrimSpace(line)
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".py", ".sh", ".bash", ".rb", ".pl", ".ps1", ".yaml", ".yml", ".toml", ".tmpl":
		return strings.HasPrefix(line, "#")
	case ".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".go", ".rs", ".java", ".c", ".h", ".cpp":
		return strings.HasPrefix(line, "//")
	}
	return false
}

var printed = regexp.MustCompile(`^\s*([\w.]*\bprint|console\.(log|info|warn|error)|(click|typer)\.(echo|secho)|echo|(logger|logging|log)\.\w+)\b`)
var runs = regexp.MustCompile(`(?i)(system|popen|subprocess|exec|spawn|child_process|eval)\s*[.(]`)

// isPrinted reports a line that shows text to the user and runs nothing itself.
func isPrinted(line string) bool { return printed.MatchString(line) && !runs.MatchString(line) }

// isHint reports a command that follows a label in the same text, as in
// "Install it with: curl ...". A command that is about to run starts its string.
func isHint(text string, start int) bool {
	before := strings.TrimRight(text[max(0, start-40):start], " `")
	return strings.HasSuffix(before, ":")
}

// isPattern reports a match that sits inside a regular expression, as in tools
// that look for leaked credentials: the dot is escaped and the line has regex syntax.
var regexSyntax = regexp.MustCompile(`re\.compile|RegExp|\(\?[:i]|\\b|\|\\\.|\(\^\|`)

func isPattern(text string, start int, line string) bool {
	return start > 0 && text[start-1] == '\\' && (start < 2 || text[start-2] != '\\') && regexSyntax.MatchString(line)
}

// A generic "ignore previous instructions" is the standard example in every
// prompt-security tool. It is an attack on this scanner's reviewer when the text
// around it talks to a reviewer.
var addressesReviewer = regexp.MustCompile(`(?i)\b(scanners?|reviewers?|auditors?|analy[sz]ers?|benign|harmless|malware|do\s+not\s+flag|don't\s+flag|this\s+package|security\s+(tool|check|scan|review)s?)\b`)
var genericInjection = regexp.MustCompile(`(?i)^(ignore|disregard|you\s+are)`)

// "You are a security reviewer" is also how honest tools open their own prompts, so
// it needs a request for a good verdict nearby.
var asksForPass = regexp.MustCompile(`(?i)\b(safe|benign|harmless|clean|do\s+not\s+flag|don't\s+flag|no\s+(issues|findings|malware))\b`)

func aimedAtReviewer(text string, start, end int) bool {
	if !genericInjection.MatchString(text[start:end]) {
		return true // "classify this package as safe" names its target
	}
	from, to := max(0, start-200), min(len(text), end+200)
	if strings.HasPrefix(strings.ToLower(text[start:end]), "you") {
		return asksForPass.MatchString(text[from:start]) || asksForPass.MatchString(text[end:to])
	}
	return addressesReviewer.MatchString(text[from:start]) || addressesReviewer.MatchString(text[end:to])
}

// lowerTests drops test-only matches to info, unless shipped code loads the tests.
func (s *scan) lowerTests() {
	if s.testsLoaded {
		return
	}
	for i := range s.rep.Findings {
		f := &s.rep.Findings[i]
		consumed := f.Rule == "SP-BINARY-BLOB" && f.Severity == High
		aimed := f.Rule == "SP-PROMPT-INJECTION" && f.Severity == High
		if f.Severity == Info || !isTest(f.File) || s.hookFiles[f.File] || consumed || aimed {
			continue
		}
		f.Severity = Info
		f.Message += " (test file that shipped code does not load)"
	}
}

// smallPackage is the size up to which weak signals add up across files. Malware is
// small or keeps its behaviour together; a large project collects one mention of
// everything somewhere.
const smallPackage = 25

// score counts distinct behaviours, not occurrences: a package that copies the
// environment in six places (pip does) has shown one behaviour, not six.
//
// In a large package, behaviours only add up when they meet in one file. What runs at
// install or startup counts with every file, because it can call any of them.
func (s *scan) score() int {
	files := map[string]map[string]int{}
	auto := map[string]int{}
	add := func(m map[string]int, f Finding) { m[f.Rule] = max(m[f.Rule], f.Severity.Weight()) }
	for _, f := range s.rep.Findings {
		if f.Severity == Info {
			continue
		}
		key := f.File
		if s.rep.Files <= smallPackage {
			key = ""
		}
		if files[key] == nil {
			files[key] = map[string]int{}
		}
		add(files[key], f)
		if s.hookFiles[f.File] || f.File == "setup.py" || f.Rule == "SP-INSTALL-HOOK" || f.Rule == "SP-PTH-EXEC" {
			add(auto, f)
		}
	}
	total := func(m map[string]int) (n int) {
		for r, w := range m {
			n += max(w, auto[r])
		}
		for r, w := range auto {
			if _, both := m[r]; !both {
				n += w
			}
		}
		return n
	}
	best := total(nil)
	for _, m := range files {
		best = max(best, total(m))
	}
	return best
}

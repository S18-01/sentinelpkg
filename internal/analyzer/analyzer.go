// Package analyzer statically inspects an extracted (never installed) npm or
// PyPI package and reports behaviours that malicious packages rely on:
// install-time execution, dynamic code execution, obfuscated payloads,
// credential harvesting, network exfiltration, binary blobs hidden in source
// (xz-utils style), and text written to manipulate AI-based reviewers.
package analyzer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Severity weights feed the static score.
type Severity string

const (
	Info   Severity = "info"
	Medium Severity = "medium"
	High   Severity = "high"
)

func (s Severity) Weight() int {
	switch s {
	case High:
		return 3
	case Medium:
		return 1
	}
	return 0
}

// Finding is one piece of evidence. File is relative to the package root and
// Line is 1-based; together with Snippet they let the guard verify that any
// evidence an LLM cites actually exists.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Snippet  string   `json:"snippet"`
	Message  string   `json:"message"`

	// evidence is the full matched line, literal or content hash. Snippet is
	// shortened for display, which would hide a change late in a long line
	// (minified code, encoded payloads); Diff compares this instead.
	evidence string
}

// Report is the static result for one package.
type Report struct {
	Package  string    `json:"package"`
	Findings []Finding `json:"findings"`
	Score    int       `json:"score"`
	Verdict  string    `json:"verdict"` // "malicious" or "benign"
	Files    int       `json:"files_scanned"`
}

// MaliciousThreshold: one high-severity behaviour, or three distinct medium ones.
const MaliciousThreshold = 3

const (
	maxFileBytes = 2 << 20  // skip files larger than 2 MiB (logged as info)...
	maxHookBytes = 16 << 20 // ...unless they run at install: npm worms ship as multi-megabyte bundles
)

// Analyze walks root and applies every rule. It never executes package code.
func Analyze(root string) (Report, error) {
	manifest, _ := os.ReadFile(filepath.Join(root, "package.json"))
	s := newScan(filepath.Base(root), manifest)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() { // ignore symlinks: never follow them out of the package
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		info, err := d.Info()
		if err != nil {
			return err
		}
		return s.add(filepath.ToSlash(rel), info.Size(), func() ([]byte, error) { return os.ReadFile(path) })
	})
	if err != nil {
		return s.rep, err
	}
	return s.finish(), nil
}

// AnalyzeFiles applies the same rules to a package held in memory, keyed by
// slash-separated path. It lets the engine run where there is no file system,
// such as a browser.
func AnalyzeFiles(name string, files map[string][]byte) Report {
	s := newScan(name, files["package.json"])
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
next:
	for _, p := range paths {
		dirs := strings.Split(p, "/")
		for _, d := range dirs[:len(dirs)-1] {
			if skipDir(d) {
				continue next
			}
		}
		data := files[p]
		s.add(p, int64(len(data)), func() ([]byte, error) { return data, nil }) // cannot fail: data is in memory
	}
	return s.finish()
}

func skipDir(name string) bool { return name == ".git" || name == "node_modules" }

// scan accumulates one package's findings, whatever its files are read from.
type scan struct {
	rep       Report
	hookFiles map[string]bool
	buildText map[string]string // build/install-time files, for the test-blob consumer check

	hasHook     bool // package.json runs something at install
	testsLoaded bool // shipped code imports, opens or runs something in a test folder
}

func newScan(name string, manifest []byte) *scan {
	return &scan{rep: Report{Package: name}, hookFiles: installHookTargets(manifest), hasHook: hasInstallHook(string(manifest)), buildText: map[string]string{}}
}

func (s *scan) add(rel string, size int64, read func() ([]byte, error)) error {
	hook := s.hookFiles[rel] || rel == "setup.py"
	if size > maxFileBytes {
		f := Finding{Rule: "SP-LARGE-FILE", Severity: Info, File: rel, Message: "file larger than 2 MiB skipped"}
		switch {
		case hook:
			f.Severity, f.Message = High, "an install hook runs a script larger than 2 MiB"
		case s.hasHook && isScript(rel):
			f.Severity, f.Message = Medium, "script larger than 2 MiB in a package that runs code at install"
		}
		s.rep.Findings = append(s.rep.Findings, f)
		if !hook || size > maxHookBytes {
			return nil
		}
	}
	data, err := read()
	if err != nil {
		return err
	}
	s.rep.Files++
	if s.hookFiles[rel] || isBuildFile(rel) {
		s.buildText[rel] = string(data)
	}
	if !s.testsLoaded && isCode(rel) && !isTest(rel) && loadsTests.Match(data) {
		s.testsLoaded = true
	}
	s.rep.Findings = append(s.rep.Findings, scanFile(rel, data, s.hookFiles[rel])...)
	return nil
}

func (s *scan) finish() Report {
	escalateConsumedBlobs(s.rep.Findings, s.buildText)
	s.lowerTests()
	rep := s.rep
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].File != rep.Findings[j].File {
			return rep.Findings[i].File < rep.Findings[j].File
		}
		return rep.Findings[i].Line < rep.Findings[j].Line
	})
	rep.Score = s.score()
	rep.Verdict = "benign"
	if rep.Score >= MaliciousThreshold {
		rep.Verdict = "malicious"
	}
	return rep
}

func scanFile(rel string, data []byte, hookTarget bool) []Finding {
	if isBinary(data) {
		return binaryRule(rel, data)
	}
	text := string(data)
	var out []Finding
	base := strings.ToLower(filepath.Base(rel))
	// Code runs at install time if it is setup.py or a file an npm install hook executes.
	installTime := hookTarget || isSetupPy(rel, text) || (base == "package.json" && hasInstallHook(text))
	if base == "package.json" {
		out = append(out, installHookRule(rel, text)...)
		out = append(out, remoteDependencyRule(rel, text)...)
	}
	if base == "setup.py" {
		out = append(out, setupPyRule(rel, text)...)
	}
	if strings.HasSuffix(base, ".pth") {
		out = append(out, pthRule(rel, text)...)
	}
	out = append(out, obfuscatorRule(rel, text, installTime)...)
	out = append(out, lineRules(rel, text, installTime)...)
	out = append(out, blobRule(rel, text, installTime)...)
	return out
}

var usesSetuptools = regexp.MustCompile(`\b(setuptools|distutils)\b|\bsetup\s*\(`)

// isSetupPy tells the setup.py that pip runs from a module that is only called setup.py,
// such as the "setup" command of a CLI.
func isSetupPy(rel, text string) bool {
	return rel == "setup.py" || (strings.EqualFold(filepath.Base(rel), "setup.py") && usesSetuptools.MatchString(text))
}

// installHookTargets returns files that package.json install hooks execute,
// e.g. "postinstall": "node scripts/setup.js" -> scripts/setup.js. Node also accepts
// "node scripts/setup" and "node .", so those are resolved the way Node resolves them.
func installHookTargets(manifest []byte) map[string]bool {
	targets := map[string]bool{}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(manifest, &pkg) != nil {
		return targets
	}
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		fields := strings.Fields(pkg.Scripts[hook])
		for i, tok := range fields {
			tok = strings.TrimPrefix(filepath.ToSlash(tok), "./")
			if i > 0 && fields[i-1] == "node" && !strings.HasPrefix(tok, "-") {
				dir := strings.Trim(tok, "./")
				for _, try := range []string{dir + ".js", dir + ".cjs", dir + "/index.js"} {
					targets[strings.TrimPrefix(try, "/")] = true
				}
			}
			if ext := filepath.Ext(tok); ext == ".js" || ext == ".cjs" || ext == ".mjs" || ext == ".sh" || ext == ".py" {
				targets[tok] = true
			}
		}
	}
	return targets
}

func isBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

// ShannonEntropy in bits per byte.
func ShannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(len(b))
		h -= p * math.Log2(p)
	}
	return h
}

func lineOf(text string, offset int) int {
	return strings.Count(text[:offset], "\n") + 1
}

// fingerprint is a short, stable stand-in for content that may be very large.
func fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func snippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}

// isBuildFile reports files that run while a package is built or installed.
func isBuildFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "setup.py", "makefile", "configure", "cmakelists.txt", "build.rs", "build.sh", "install.sh", "binding.gyp":
		return true
	}
	ext := filepath.Ext(base)
	return ext == ".m4" || ext == ".sh" || ext == ".ac" || ext == ".am"
}

// escalateConsumedBlobs raises a test-directory binary blob to high when build or
// install code references it by name: hidden payloads only matter if something
// extracts and runs them, which is how the xz-utils backdoor worked.
func escalateConsumedBlobs(findings []Finding, buildText map[string]string) {
	for i := range findings {
		f := &findings[i]
		if f.Rule != "SP-BINARY-BLOB" || !strings.Contains(f.Message, "test/fixture") {
			continue
		}
		name := filepath.Base(f.File)
		for file, text := range buildText {
			if strings.Contains(text, name) {
				f.Severity = High
				f.Message += ", and build/install code (" + file + ") reads it (xz-utils pattern)"
				break
			}
		}
	}
}

// hasInstallHook reports whether package.json declares a script npm runs on install.
func hasInstallHook(text string) bool {
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal([]byte(text), &pkg) != nil {
		return false
	}
	for _, h := range []string{"preinstall", "install", "postinstall"} {
		if pkg.Scripts[h] != "" {
			return true
		}
	}
	return false
}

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

const maxFileBytes = 2 << 20 // skip files larger than 2 MiB (logged as info)

// Analyze walks root and applies every rule. It never executes package code.
func Analyze(root string) (Report, error) {
	rep := Report{Package: filepath.Base(root)}
	hookFiles := installHookTargets(root)
	buildText := map[string]string{} // build/install-time files, for the test-blob consumer check
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() { // ignore symlinks: never follow them out of the package
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxFileBytes {
			rep.Findings = append(rep.Findings, Finding{Rule: "SP-LARGE-FILE", Severity: Info, File: rel,
				Message: "file larger than 2 MiB skipped"})
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rep.Files++
		if hookFiles[rel] || isBuildFile(rel) {
			buildText[rel] = string(data)
		}
		rep.Findings = append(rep.Findings, scanFile(rel, data, hookFiles[rel])...)
		return nil
	})
	if err != nil {
		return rep, err
	}
	escalateConsumedBlobs(rep.Findings, buildText)
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].File != rep.Findings[j].File {
			return rep.Findings[i].File < rep.Findings[j].File
		}
		return rep.Findings[i].Line < rep.Findings[j].Line
	})
	// Score distinct behaviours, not occurrences: a package that copies the
	// environment in six places (pip does) has shown one behaviour, not six.
	best := map[string]int{}
	for _, f := range rep.Findings {
		if w := f.Severity.Weight(); w > best[f.Rule] {
			best[f.Rule] = w
		}
	}
	for _, w := range best {
		rep.Score += w
	}
	rep.Verdict = "benign"
	if rep.Score >= MaliciousThreshold {
		rep.Verdict = "malicious"
	}
	return rep, nil
}

func scanFile(rel string, data []byte, hookTarget bool) []Finding {
	if isBinary(data) {
		return binaryRule(rel, data)
	}
	text := string(data)
	var out []Finding
	base := strings.ToLower(filepath.Base(rel))
	// Code runs at install time if it is setup.py or a file an npm install hook executes.
	installTime := hookTarget || base == "setup.py" || (base == "package.json" && hasInstallHook(text))
	if base == "package.json" {
		out = append(out, installHookRule(rel, text)...)
	}
	if base == "setup.py" {
		out = append(out, setupPyRule(rel, text)...)
	}
	out = append(out, lineRules(rel, text, installTime)...)
	out = append(out, blobRule(rel, text)...)
	return out
}

// installHookTargets returns files that package.json install hooks execute,
// e.g. "postinstall": "node scripts/setup.js" -> scripts/setup.js.
func installHookTargets(root string) map[string]bool {
	targets := map[string]bool{}
	data, err := os.ReadFile(filepath.Join(root, "package.json"))
	if err != nil {
		return targets
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(data, &pkg) != nil {
		return targets
	}
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		for _, tok := range strings.Fields(pkg.Scripts[hook]) {
			tok = strings.TrimPrefix(filepath.ToSlash(tok), "./")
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

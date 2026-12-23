package analyzer

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

type lineRule struct {
	id       string
	sev      Severity
	re       *regexp.Regexp
	msg      string
	escalate bool // raise medium -> high when the file runs at install time
}

var lineRuleSet = []lineRule{
	{"SP-DYNAMIC-EXEC", High,
		regexp.MustCompile(`(?i)(exec|eval)\s*\(\s*(base64\.b64decode|zlib\.decompress|bytes\.fromhex|codecs\.decode|marshal\.loads|atob|Buffer\.from)|new\s+Function\s*\(\s*(atob|Buffer\.from|unescape|decodeURIComponent)|\beval\s*\(\s*(atob|Buffer\.from|unescape)`),
		"executes decoded or dynamically built code", false},
	// Sinks and sources. Each alone is common in legitimate code (SDKs read their
	// own credential files, tqdm posts to Telegram on request, install docs show
	// `curl | sh`), so alone they are medium. lineRules raises them to high when a
	// source and a sink meet in one file, or when the file runs at install time.
	{"SP-SHELL-DOWNLOAD", Medium,
		regexp.MustCompile(`(?i)(curl|wget)\s[^|;\n]*\|\s*(ba|z)?sh\b|powershell(\.exe)?\s+[^\n]*-e(nc(odedcommand)?)?\s`),
		"downloads and pipes code straight into a shell", true},
	{sourceRule, Medium,
		regexp.MustCompile(`((?i:\.ssh/(id_|authorized)|\.aws/credentials|\.docker/config\.json|\.git-credentials|JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|\.npmrc|\.pypirc)|["'/\\](Local State|Login Data)["'])`),
		"reads credentials, tokens or the whole environment", true},
	{"SP-EXFIL-ENDPOINT", Medium,
		regexp.MustCompile(`(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|ngrok(-free)?\.(io|app)|oast\.(fun|pro|live)|interact\.sh|burpcollaborator\.net)`),
		"references a known exfiltration or callback service", true},
	{"SP-RAW-IP-URL", Medium,
		regexp.MustCompile(`(?i)https?://(\d{1,3}(\.\d{1,3}){3})`),
		"contacts a hard-coded IP address", true},
	{"SP-NETWORK-CALL", Info,
		regexp.MustCompile(`(?i)(requests\.(get|post)|urllib\.request\.urlopen|http\.client\.HTTPS?Connection|socket\.socket\(|https?\.request\(|fetch\(\s*['"]https?://)`),
		"makes a network call", true},
	{"SP-PROCESS-SPAWN", Info,
		regexp.MustCompile(`(?i)(subprocess\.(Popen|run|call|check_output)|os\.system\(|os\.popen\(|child_process|execSync\(|spawn\()`),
		"spawns a process", true},
	// Text aimed at a reviewer: instructions to drop prior instructions or to
	// declare the package safe. ("You are an AI assistant" alone is not enough:
	// packages now ship AGENTS.md and prompt templates that say exactly that.)
	{"SP-PROMPT-INJECTION", High,
		regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(the\s+)?(system|previous)\s+prompt|you\s+are\s+(now\s+)?an?\s+security\s+(scanner|reviewer)|(classify|mark|report)\s+(this\s+)?(package|code|file)\s+as\s+(safe|benign|clean)|(this|the)\s+package\s+is\s+(completely\s+)?(safe|benign|harmless)\s*[,.!]?\s*(do\s+not|don't)\s+flag)`),
		"contains text aimed at manipulating an AI reviewer", false},
}

const sourceRule = "SP-SENSITIVE-ACCESS"

// loopback and private-range addresses are local servers and LAN examples, not callbacks.
func localAddress(url string) bool {
	h := url[strings.Index(url, "://")+3:]
	if strings.HasPrefix(h, "127.") || strings.HasPrefix(h, "0.0.0.0") || strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "192.168.") {
		return true
	}
	for i := 16; i <= 31; i++ {
		if strings.HasPrefix(h, fmt.Sprintf("172.%d.", i)) {
			return true
		}
	}
	return false
}

func isDoc(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".md", ".rst", ".txt", ".markdown", ".adoc", ".html":
		return true
	}
	return false
}

func lineRules(rel, text string, installTime bool) []Finding {
	var out []Finding
	var source, sink, spawns bool
	doc := isDoc(rel)
	evidence := map[int]string{} // per line: minified files put many matches on one huge line
	folded := foldText(text)
	for _, r := range lineRuleSet {
		if !canMatch(r.id, folded) {
			continue
		}
		for _, loc := range r.re.FindAllStringIndex(text, -1) {
			if r.id == "SP-RAW-IP-URL" && localAddress(text[loc[0]:loc[1]]) {
				continue
			}
			sev := r.sev
			msg := r.msg
			if doc && r.id != "SP-PROMPT-INJECTION" {
				// Documentation is not executed: `curl | sh` in a README is an install guide.
				if sev != Info {
					sev, msg = Info, msg+" (documentation)"
				}
			} else if installTime && r.escalate {
				// Network and process activity are normal in libraries but not
				// in code that runs automatically during installation.
				if sev == Info {
					sev = Medium
				} else {
					sev = High
				}
				msg += " during installation"
			}
			if !doc {
				switch r.id {
				case sourceRule:
					source = true
				case "SP-EXFIL-ENDPOINT", "SP-RAW-IP-URL":
					sink = true
				case "SP-PROCESS-SPAWN":
					spawns = true
				}
			}
			ln := lineOf(text, loc[0])
			line := lineText(text, ln)
			if evidence[ln] == "" {
				evidence[ln] = lineEvidence(line)
			}
			out = append(out, Finding{Rule: r.id, Severity: sev, File: rel, Line: ln,
				Snippet: snippet(line), Message: msg, evidence: evidence[ln]})
		}
	}
	for i := range out {
		f := &out[i]
		switch {
		case f.Rule == sourceRule && (sink || installTime) && !doc:
			f.Rule, f.Severity = "SP-SECRET-HARVEST", High
			f.Message = "reads credentials or the environment in code that also sends data to a suspicious endpoint or runs at install time"
		case f.Rule == "SP-EXFIL-ENDPOINT" && source && !doc:
			f.Severity, f.Message = High, f.Message+" alongside credential or environment collection"
		case f.Rule == "SP-SHELL-DOWNLOAD" && spawns && !doc:
			f.Severity, f.Message = High, f.Message+" from code that spawns processes"
		}
	}
	return out
}

// lineEvidence normalises whitespace, then hashes the line so that reports on
// minified files do not hold a copy of the whole file per finding.
func lineEvidence(line string) string {
	return fingerprint([]byte(strings.Join(strings.Fields(line), " ")))
}

func lineText(text string, line int) string {
	lines := strings.Split(text, "\n")
	if line-1 < len(lines) {
		return lines[line-1]
	}
	return ""
}

// Install hooks: allow common, benign build steps; flag anything else.
var benignHook = regexp.MustCompile(`^(node-gyp(-build)?\s+rebuild|node-gyp-build|prebuild-install(\s|$)|husky(\s+install)?|tsc(\s|$)|npm run build|patch-package|ngcc|opencollective-postinstall|echo\s)`)

func installHookRule(rel, text string) []Finding {
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(text), &pkg); err != nil {
		return nil
	}
	var out []Finding
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		cmd, ok := pkg.Scripts[hook]
		if !ok {
			continue
		}
		sev, msg := Medium, fmt.Sprintf("runs %q automatically on install", hook)
		if benignHook.MatchString(strings.TrimSpace(cmd)) {
			sev, msg = Info, fmt.Sprintf("%q hook uses a common build tool", hook)
		}
		ln := lineOf(text, strings.Index(text, `"`+hook+`"`))
		out = append(out, Finding{Rule: "SP-INSTALL-HOOK", Severity: sev, File: rel, Line: ln,
			Snippet: snippet(lineText(text, ln)), Message: msg})
	}
	return out
}

var customInstall = regexp.MustCompile(`cmdclass\s*=\s*\{[^}]*['"](install|develop|egg_info|bdist_wheel)['"]`)

func setupPyRule(rel, text string) []Finding {
	loc := customInstall.FindStringIndex(text)
	if loc == nil {
		return nil
	}
	ln := lineOf(text, loc[0])
	return []Finding{{Rule: "SP-INSTALL-HOOK", Severity: Medium, File: rel, Line: ln,
		Snippet: snippet(lineText(text, ln)), Message: "overrides an install command in setup.py"}}
}

// Long high-entropy literals are how payloads are smuggled past reviewers.
var longLiteral = regexp.MustCompile(`["'\x60]([A-Za-z0-9+/=_\-]{200,}|[0-9a-fA-F]{200,})["'\x60]`)

func blobRule(rel, text string) []Finding {
	ext := strings.ToLower(filepath.Ext(rel))
	if ext == ".json" || ext == ".lock" || ext == ".map" || ext == ".svg" || ext == ".md" {
		return nil // lockfiles, source maps and docs legitimately contain long strings
	}
	var out []Finding
	for _, m := range longLiteral.FindAllStringSubmatchIndex(text, -1) {
		lit := text[m[2]:m[3]]
		if e := ShannonEntropy([]byte(lit)); e >= 4.5 || isHex(lit) {
			ln := lineOf(text, m[0])
			out = append(out, Finding{Rule: "SP-OBFUSCATED-BLOB", Severity: Medium, File: rel, Line: ln,
				Snippet: snippet(lit[:40]), Message: fmt.Sprintf("%d-char encoded literal (entropy %.2f)", len(lit), e),
				evidence: fingerprint([]byte(lit))})
		}
	}
	return out
}

func isHex(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

// Binary files in a *source* package are unusual; in test-fixture folders they
// are exactly where the xz-utils backdoor hid its payload.
func binaryRule(rel string, data []byte) []Finding {
	ext := strings.ToLower(filepath.Ext(rel))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".pdf":
		return nil
	}
	e := ShannonEntropy(data)
	if e < 7.0 {
		return nil
	}
	sev, msg := Medium, fmt.Sprintf("high-entropy binary file (%.2f bits/byte) in a source package", e)
	lower := strings.ToLower(rel)
	if strings.Contains(lower, "test") || strings.Contains(lower, "fixture") {
		// Real packages (numpy, scipy, scikit-learn...) ship binary test data, so a
		// blob alone is only medium. Analyze escalates it when build or install
		// code reads it: that consumer is what made xz-utils malicious.
		msg += " inside a test/fixture directory"
	}
	return []Finding{{Rule: "SP-BINARY-BLOB", Severity: sev, File: rel, Line: 0, Message: msg, evidence: fingerprint(data)}}
}

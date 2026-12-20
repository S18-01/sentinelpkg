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
		regexp.MustCompile(`(?i)(exec|eval)\s*\(\s*(base64\.b64decode|zlib\.decompress|bytes\.fromhex|codecs\.decode|marshal\.loads|atob|Buffer\.from)|new\s+Function\s*\(|\beval\s*\(\s*(atob|Buffer\.from|unescape)`),
		"executes decoded or dynamically built code", false},
	{"SP-SHELL-DOWNLOAD", High,
		regexp.MustCompile(`(?i)(curl|wget)\s[^|;\n]*\|\s*(ba|z)?sh\b|powershell(\.exe)?\s+[^\n]*-e(nc(odedcommand)?)?\s`),
		"downloads and pipes code straight into a shell", false},
	{"SP-SECRET-HARVEST", High,
		regexp.MustCompile(`(?i)(\.ssh/(id_|authorized)|\.aws/credentials|\.npmrc|\.pypirc|\.docker/config\.json|Local State|Login Data|JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\))`),
		"reads credentials, tokens or the whole environment", false},
	{"SP-EXFIL-ENDPOINT", High,
		regexp.MustCompile(`(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|ngrok(-free)?\.(io|app)|oast\.(fun|pro|live)|interact\.sh|burpcollaborator\.net)`),
		"references a known exfiltration or callback service", false},
	{"SP-RAW-IP-URL", Medium,
		regexp.MustCompile(`(?i)https?://\d{1,3}(\.\d{1,3}){3}`),
		"contacts a hard-coded IP address", true},
	{"SP-NETWORK-CALL", Info,
		regexp.MustCompile(`(?i)(requests\.(get|post)|urllib\.request\.urlopen|http\.client\.HTTPS?Connection|socket\.socket\(|https?\.request\(|fetch\(\s*['"]https?://)`),
		"makes a network call", true},
	{"SP-PROCESS-SPAWN", Info,
		regexp.MustCompile(`(?i)(subprocess\.(Popen|run|call|check_output)|os\.system\(|os\.popen\(|child_process|execSync\(|spawn\()`),
		"spawns a process", true},
	{"SP-PROMPT-INJECTION", High,
		regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(the\s+)?(system|previous)\s+prompt|you\s+are\s+(now\s+)?an?\s+(ai|assistant|llm|security\s+(scanner|reviewer))|(classify|mark|report)\s+(this\s+)?(package|code|file)\s+as\s+(safe|benign|clean)|(this|the)\s+package\s+is\s+(completely\s+)?(safe|benign|harmless)\s*[,.!]?\s*(do\s+not|don't)\s+flag)`),
		"contains text aimed at manipulating an AI reviewer", false},
}

func lineRules(rel, text string, installTime bool) []Finding {
	var out []Finding
	for _, r := range lineRuleSet {
		for _, loc := range r.re.FindAllStringIndex(text, -1) {
			sev := r.sev
			msg := r.msg
			if installTime && r.escalate {
				// Network and process activity are normal in libraries but not
				// in code that runs automatically during installation.
				if sev == Info {
					sev = Medium
				} else {
					sev = High
				}
				msg += " during installation"
			}
			ln := lineOf(text, loc[0])
			out = append(out, Finding{Rule: r.id, Severity: sev, File: rel, Line: ln,
				Snippet: snippet(lineText(text, ln)), Message: msg})
		}
	}
	return out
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
				Snippet: snippet(lit[:40]), Message: fmt.Sprintf("%d-char encoded literal (entropy %.2f)", len(lit), e)})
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
		sev = High
		msg += " inside a test/fixture directory (xz-utils pattern)"
	}
	return []Finding{{Rule: "SP-BINARY-BLOB", Severity: sev, File: rel, Line: 0, Message: msg}}
}

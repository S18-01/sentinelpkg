package analyzer

import (
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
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
		regexp.MustCompile(`(?i)(exec|eval)\s*\(\s*(compile\s*\(\s*)?(base64\.b64decode|(zlib|lzma|bz2|gzip)\.decompress|bytes\.fromhex|codecs\.decode|marshal\.loads|atob|Buffer\.from|__import__\s*\(|requests\.get|urlopen|urllib\.request\.urlopen)|new\s+Function\s*\(\s*(atob|Buffer\.from|unescape|decodeURIComponent)|\beval\s*\(\s*(atob|Buffer\.from|unescape)`),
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
		regexp.MustCompile(`(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|ngrok(-free)?\.(io|app)|oast\.(fun|pro|live)|interact\.sh|burpcollaborator\.net|oastify\.com|webhook\.site|pipedream\.net|requestbin\.(com|net)|requestrepo\.com|canarytokens\.(com|org)|dnslog\.cn)`),
		"references a known exfiltration or callback service", true},
	{"SP-RAW-IP-URL", Medium,
		regexp.MustCompile(`(?i)https?://(\d{1,3}(\.\d{1,3}){3})`),
		"contacts a hard-coded IP address", true},
	{"SP-NETWORK-CALL", Info,
		regexp.MustCompile(`(?i)(requests\.(get|post)|urllib\.request\.urlopen|http\.client\.HTTPS?Connection|socket\.socket\(|https?\.(request|get)\(|\bfetch\(|\baxios\b|\bdns\.(lookup|resolve\w*)\(|XMLHttpRequest)`),
		"makes a network call", true},
	{"SP-PROCESS-SPAWN", Info,
		regexp.MustCompile(`(?i)(subprocess\.(Popen|run|call|check_output)|os\.system\(|os\.popen\(|child_process|execSync\(|spawn\()`),
		"spawns a process", true},
	// Who and where the machine is. Telemetry reads it too, so it stays info unless the
	// file also calls out; at install time it is how a dependency-confusion beacon reports in.
	{"SP-HOST-RECON", Info,
		regexp.MustCompile(`(os\.hostname\(\)|os\.userInfo\(|os\.networkInterfaces\(|socket\.gethostname\(|getpass\.getuser\(|platform\.node\(|os\.getlogin\()`),
		"reads the machine or user name", true},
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
	base := filepath.Base(rel)
	return base == "PKG-INFO" || base == "METADATA" // the README, repeated by the build tool
}

func lineRules(rel, text string, installTime bool) []Finding {
	var out []Finding
	var source, sink, network bool
	var spawnLines []int
	doc := isDoc(rel)
	lines := strings.Split(text, "\n")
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
			ln := lineOf(text, loc[0])
			line := lines[ln-1]
			talk := "" // why this match is something the package says, not something it does
			switch {
			case r.id == "SP-DYNAMIC-EXEC" || r.id == "SP-PROMPT-INJECTION":
			case isComment(rel, line):
				talk = " (comment)"
			case r.id == "SP-SHELL-DOWNLOAD" && (isPrinted(line) || isHint(text, loc[0])):
				talk = " (printed as a hint)"
			case r.id == sourceRule && isPattern(text, loc[0], line):
				talk = " (search pattern)"
			}
			if r.id == "SP-PROMPT-INJECTION" && !aimedAtReviewer(text, loc[0], loc[1]) {
				sev, msg = Medium, "contains a prompt-injection phrase"
			}
			if talk != "" {
				sev, msg = Info, msg+talk
			} else if doc && r.id != "SP-PROMPT-INJECTION" {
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
			if !doc && talk == "" {
				switch r.id {
				case sourceRule:
					source = true
				case "SP-EXFIL-ENDPOINT", "SP-RAW-IP-URL":
					sink = true
				case "SP-PROCESS-SPAWN":
					spawnLines = append(spawnLines, ln)
				case "SP-NETWORK-CALL":
					network = true
				}
			}
			if evidence[ln] == "" {
				evidence[ln] = lineEvidence(line)
			}
			out = append(out, Finding{Rule: r.id, Severity: sev, File: rel, Line: ln,
				Snippet: snippet(line), Message: msg, evidence: evidence[ln]})
		}
	}
	for i := range out {
		f := &out[i]
		if strings.HasSuffix(f.Message, ")") {
			continue // already explained as documentation, a comment, a hint or a pattern
		}
		switch {
		case f.Rule == sourceRule && (sink || installTime) && !doc:
			f.Rule, f.Severity = "SP-SECRET-HARVEST", High
			f.Message = "reads credentials or the environment in code that also sends data to a suspicious endpoint or runs at install time"
		case f.Rule == "SP-EXFIL-ENDPOINT" && source && !doc:
			f.Severity, f.Message = High, f.Message+" alongside credential or environment collection"
		case f.Rule == "SP-SHELL-DOWNLOAD" && near(spawnLines, f.Line) && !doc:
			f.Severity, f.Message = High, f.Message+" from code that spawns processes"
		case f.Rule == sourceRule && !network && !strings.Contains(f.Message, "installation") && envCopy.MatchString(f.Snippet):
			// Handing a child process its environment is routine. It is worth a point
			// only in a file that could send the copy somewhere.
			f.Severity = Info
		case f.Rule == "SP-HOST-RECON" && network && f.Severity == Info:
			f.Severity, f.Message = Medium, f.Message+" in code that makes network calls"
		}
	}
	return out
}

var envCopy = regexp.MustCompile(`dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)`)

// near reports whether a process is started within a few lines: a download command in
// one function and an unrelated subprocess call in another are not one behaviour.
func near(lines []int, at int) bool {
	for _, l := range lines {
		if l >= at-10 && l <= at+10 {
			return true
		}
	}
	return false
}

// A .pth file in site-packages runs every line that starts with "import" each time
// Python starts, so code there needs no install hook and no import of the package.
var pthLoader = regexp.MustCompile(`(?i)(exec|eval)\s*\(|base64|subprocess|urllib|socket|requests|os\.system|popen|marshal|zlib`)

func pthRule(rel, text string) []Finding {
	for i, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "import ") && !strings.HasPrefix(line, "import\t") {
			continue
		}
		sev, msg := Medium, "runs code every time Python starts"
		if pthLoader.MatchString(line) {
			sev, msg = High, "runs a hidden loader every time Python starts"
		}
		return []Finding{{Rule: "SP-PTH-EXEC", Severity: sev, File: rel, Line: i + 1,
			Snippet: snippet(line), Message: msg, evidence: lineEvidence(line)}}
	}
	return nil
}

// javascript-obfuscator renames everything to _0x1a2b3c. Minifiers never do.
var obfuscatedName = regexp.MustCompile(`\b_0x[0-9a-f]{4,8}\b`)

func obfuscatorRule(rel, text string, installTime bool) []Finding {
	if !isCode(rel) || !strings.Contains(text, "_0x") {
		return nil
	}
	locs := obfuscatedName.FindAllStringIndex(text, 30)
	if len(locs) < 30 {
		return nil
	}
	msg := "deliberately obfuscated JavaScript"
	if installTime {
		msg += " that runs during installation"
	}
	ln := lineOf(text, locs[0][0])
	line := lineText(text, ln)
	return []Finding{{Rule: "SP-OBFUSCATED-CODE", Severity: High, File: rel, Line: ln,
		Snippet: snippet(line), Message: msg, evidence: lineEvidence(line)}}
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

// A dependency on a git repository or a URL is fetched outside the registry: no
// scanner of registry packages sees it, and its prepare script runs on install.
func remoteDependencyRule(rel, text string) []Finding {
	var pkg struct {
		Dependencies         map[string]string `json:"dependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if rel != "package.json" || json.Unmarshal([]byte(text), &pkg) != nil {
		return nil
	}
	for _, deps := range []map[string]string{pkg.Dependencies, pkg.OptionalDependencies} {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			if !remoteSource.MatchString(deps[name]) {
				continue
			}
			ln := lineOf(text, max(0, strings.Index(text, deps[name])))
			line := lineText(text, ln)
			return []Finding{{Rule: "SP-REMOTE-DEPENDENCY", Severity: Medium, File: rel, Line: ln, Snippet: snippet(line),
				Message: "installs a dependency from outside the registry", evidence: lineEvidence(line)}}
		}
	}
	return nil
}

var remoteSource = regexp.MustCompile(`(?i)^(git(\+\w+)?:|git@|github:|gitlab:|bitbucket:|https?:|[\w.-]+/[\w.-]+(#|$))`)

// Commands that have no place in an install hook: they download, or send out who installed.
var fetchingHook = regexp.MustCompile(`(?i)(^|[\s;&|(` + "`" + `$])(curl|wget|nslookup|dig|certutil|powershell(\.exe)?|whoami|hostname)(\s|$|\))`)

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
		if fetchingHook.MatchString(cmd) {
			sev, msg = High, fmt.Sprintf("%q hook fetches or reports over the network", hook)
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

func blobRule(rel, text string, installTime bool) []Finding {
	ext := strings.ToLower(filepath.Ext(rel))
	if ext == ".json" || ext == ".lock" || ext == ".map" || ext == ".svg" || ext == ".md" {
		return nil // lockfiles, source maps and docs legitimately contain long strings
	}
	var out []Finding
	for _, m := range longLiteral.FindAllStringSubmatchIndex(text, -1) {
		lit := text[m[2]:m[3]]
		if e := ShannonEntropy([]byte(lit)); e >= 4.5 || isHex(lit) {
			ln := lineOf(text, m[0])
			sev, msg := Medium, fmt.Sprintf("%d-char encoded literal (entropy %.2f)", len(lit), e)
			if installTime { // an installer has no reason to carry hidden data
				sev, msg = High, msg+" in code that runs during installation"
			}
			out = append(out, Finding{Rule: "SP-OBFUSCATED-BLOB", Severity: sev, File: rel, Line: ln,
				Snippet: snippet(lit[:40]), Message: msg,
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
	case ".webp", ".avif", ".otf", ".eot", ".mp4", ".webm", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".pdf":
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

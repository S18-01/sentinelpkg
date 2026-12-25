package analyzer

import "strings"

// Running every pattern over every byte dominates scan time on large minified
// files, and nearly all of that work cannot match. ruleNeeds lists, per rule,
// the lowercase keywords a match must contain: a rule's pattern only runs if
// every keyword of at least one entry is present in the file.
//
// This may only ever skip work, never findings. A new alternative in a
// pattern needs a matching entry here; TestPrefilterNeverHidesAMatch checks.
var ruleNeeds = map[string][][]string{
	"SP-DYNAMIC-EXEC": append(pairs([]string{"exec", "eval"}, []string{"base64.b64decode", "zlib.decompress", "bytes.fromhex",
		"codecs.decode", "marshal.loads", "atob", "buffer.from", "unescape", "lzma.decompress", "bz2.decompress", "gzip.decompress",
		"__import__", "requests.get", "urlopen"}),
		pairs([]string{"function"}, []string{"atob", "buffer.from", "unescape", "decodeuricomponent"})...),
	"SP-SHELL-DOWNLOAD": anyOf("curl", "wget", "powershell"),
	sourceRule: append(anyOf(".ssh/", ".aws/credentials", ".docker/config.json", ".git-credentials", "dict(", "os.environ.copy()",
		".npmrc", ".pypirc", "local state", "login data"), []string{"json.stringify", "process.env"}),
	"SP-EXFIL-ENDPOINT": anyOf("discord", "api.telegram.org/bot", "pastebin.com", "transfer.sh", "ngrok", "oast.", "interact.sh", "burpcollaborator.net",
		"oastify.com", "webhook.site", "pipedream.net", "requestbin.", "requestrepo.com", "canarytokens.", "dnslog.cn"),
	"SP-RAW-IP-URL": anyOf("://0", "://1", "://2", "://3", "://4", "://5", "://6", "://7", "://8", "://9"),
	"SP-NETWORK-CALL": anyOf("requests.", "urllib.request.urlopen", "http.client.http", "socket.socket(", "http.request(", "https.request(",
		"http.get(", "https.get(", "fetch(", "axios", "dns.", "xmlhttprequest"),
	"SP-HOST-RECON":    anyOf("os.hostname()", "os.userinfo(", "os.networkinterfaces(", "socket.gethostname(", "getpass.getuser(", "platform.node(", "os.getlogin("),
	"SP-PROCESS-SPAWN": anyOf("subprocess.", "os.system(", "os.popen(", "child_process", "execsync(", "spawn("),
	"SP-PROMPT-INJECTION": append(append([][]string{{"ignore", "instructions"}, {"disregard", "prompt"}, {"package", "flag"}},
		pairs([]string{"security"}, []string{"scanner", "reviewer"})...),
		pairs([]string{"classify", "mark", "report"}, []string{"safe", "benign", "clean"})...),
}

func anyOf(words ...string) [][]string {
	out := make([][]string, len(words))
	for i, w := range words {
		out[i] = []string{w}
	}
	return out
}

func pairs(a, b []string) [][]string {
	var out [][]string
	for _, x := range a {
		for _, y := range b {
			out = append(out, []string{x, y})
		}
	}
	return out
}

// foldText lowercases text the way case-insensitive patterns compare it: they
// also treat U+017F (long s) as "s", which ToLower does not. (U+212A, the
// Kelvin sign, is already lowered to "k".)
func foldText(text string) string {
	return strings.ReplaceAll(strings.ToLower(text), "\u017f", "s")
}

// canMatch reports whether a rule's pattern could match a file. Rules without
// an entry always run.
func canMatch(rule, folded string) bool {
	needs, ok := ruleNeeds[rule]
	if !ok {
		return true
	}
next:
	for _, all := range needs {
		for _, w := range all {
			if !strings.Contains(folded, w) {
				continue next
			}
		}
		return true
	}
	return false
}

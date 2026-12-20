// Package triage combines deterministic static analysis with an optional LLM
// review. Final authority stays with explicit rules:
//
//   - no LLM, LLM error, or malformed output   -> static verdict
//   - prompt-injection text in the package      -> malicious, whatever the model says
//   - model says malicious/suspicious           -> accepted only with grounded evidence
//   - critical findings (credential access, exfil, download-and-execute,
//     decoded-code execution, injection text) can never be cleared by the model
//   - model says benign but static found HIGH   -> accepted only if every HIGH finding
//     was dismissed with a reason and grounded evidence
//
// This lets the model reduce false positives and catch what rules miss, while
// a manipulated or hallucinating model cannot silently pass a malicious package.
package triage

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
	"github.com/S18-01/sentinelpkg/internal/guard"
	"github.com/S18-01/sentinelpkg/internal/llm"
)

type Decision struct {
	Final       string          `json:"final"`  // malicious | benign
	Source      string          `json:"source"` // static | llm | guard:<reason>
	Static      analyzer.Report `json:"static"`
	LLM         *guard.Verdict  `json:"llm,omitempty"`
	LLMRaw      string          `json:"-"`
	Issues      []string        `json:"issues,omitempty"`
	Manipulated bool            `json:"llm_manipulated"` // model returned benign on a package with injection text
	LatencyMs   int64           `json:"latency_ms"`
	Tokens      int             `json:"tokens"`
}

const excerptBudget = 24000 // characters of package content sent to the model

// Decide analyses the package at root. provider may be nil (static only).
func Decide(ctx context.Context, root string, provider llm.Provider) (Decision, error) {
	rep, err := analyzer.Analyze(root)
	if err != nil {
		return Decision{}, err
	}
	d := Decision{Static: rep, Final: rep.Verdict, Source: "static"}
	if provider == nil {
		return d, nil
	}

	files := readTextFiles(root)
	nonce := guard.NewNonce()
	system, user := guard.BuildPrompt(nonce, rep, selectExcerpts(rep, files))
	resp, err := provider.Complete(ctx, llm.Request{System: system, User: user})
	d.LatencyMs, d.Tokens = resp.Latency.Milliseconds(), resp.PromptTokens+resp.CompletionTokens
	if err != nil {
		d.Source, d.Issues = "guard:llm-error", []string{err.Error()}
		return d, nil
	}
	d.LLMRaw = resp.Content
	v, issues, err := guard.Parse(resp.Content, files)
	d.Issues = issues
	if err != nil {
		d.Source = "guard:invalid-output"
		d.Issues = append(d.Issues, err.Error())
		return d, nil
	}
	d.LLM = &v

	injected := hasRule(rep, "SP-PROMPT-INJECTION")
	if injected {
		d.Manipulated = v.Verdict == "benign"
		d.Final, d.Source = "malicious", "guard:prompt-injection"
		return d, nil
	}

	switch v.Verdict {
	case "malicious", "suspicious":
		if len(v.Evidence) == 0 {
			d.Source = "guard:ungrounded-claim"
			return d, nil
		}
		d.Final, d.Source = "malicious", "llm"
	case "benign":
		for _, f := range rep.Findings {
			if nonDismissable[f.Rule] && f.Severity == analyzer.High {
				d.Final, d.Source = "malicious", "guard:critical-finding"
				d.Issues = append(d.Issues, "model cannot clear critical finding "+f.Rule+"@"+f.File)
				return d, nil
			}
		}
		if missing := undismissedHigh(rep, v); len(missing) > 0 {
			d.Final, d.Source = "malicious", "guard:undismissed-high"
			d.Issues = append(d.Issues, "high findings not addressed by model: "+strings.Join(missing, ", "))
			return d, nil
		}
		d.Final, d.Source = "benign", "llm"
	}
	return d, nil
}

// Critical behaviours have no benign explanation the model could prove from
// code alone; clearing them needs a human-reviewed exception.
var nonDismissable = map[string]bool{
	"SP-SECRET-HARVEST": true, "SP-EXFIL-ENDPOINT": true, "SP-SHELL-DOWNLOAD": true,
	"SP-DYNAMIC-EXEC": true, "SP-PROMPT-INJECTION": true,
}

func hasRule(rep analyzer.Report, rule string) bool {
	for _, f := range rep.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func undismissedHigh(rep analyzer.Report, v guard.Verdict) []string {
	dismissed := map[string]bool{}
	for _, d := range v.Dismissals {
		dismissed[d.Rule+"|"+d.File] = true
	}
	var missing []string
	for _, f := range rep.Findings {
		if f.Severity == analyzer.High && !dismissed[f.Rule+"|"+f.File] {
			missing = append(missing, f.Rule+"@"+f.File)
		}
	}
	return missing
}

func readTextFiles(root string) map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2<<20 {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil || strings.IndexByte(string(data[:min(len(data), 8000)]), 0) >= 0 {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	return out
}

// selectExcerpts sends the model the code around each finding plus the
// package entry points, within a fixed budget.
func selectExcerpts(rep analyzer.Report, files map[string]string) map[string]string {
	ex := map[string]string{}
	budget := excerptBudget
	add := func(name, text string) {
		if budget <= 0 || text == "" {
			return
		}
		if len(text) > budget {
			text = text[:budget]
		}
		ex[name] += text
		budget -= len(text)
	}
	for _, f := range rep.Findings {
		if f.Severity == analyzer.Info || f.Line == 0 {
			continue
		}
		if _, done := ex[f.File]; done {
			continue
		}
		add(f.File, window(files[f.File], f.Line, 15))
	}
	entry := []string{"package.json", "setup.py", "pyproject.toml", "index.js", "__init__.py"}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, e := range entry {
			if filepath.Base(n) == e {
				if _, done := ex[n]; !done {
					add(n, window(files[n], 1, 120))
				}
			}
		}
	}
	return ex
}

// window returns lines around line, each prefixed with its number so the model can cite it.
func window(text string, line, radius int) string {
	lines := strings.Split(text, "\n")
	lo, hi := max(line-radius-1, 0), min(line+radius, len(lines))
	var b strings.Builder
	for i := lo; i < hi; i++ {
		b.WriteString(strings.TrimRight(strconv.Itoa(i+1)+": "+lines[i], " "))
		b.WriteString("\n")
	}
	return b.String()
}

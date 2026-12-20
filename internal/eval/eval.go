// Package eval measures detection quality on a labelled dataset and compares
// runs, so a model, prompt or rule change cannot silently lower detection.
package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/S18-01/sentinelpkg/internal/llm"
	"github.com/S18-01/sentinelpkg/internal/triage"
)

// Case is one labelled package. Source records where the sample came from so
// results stay reproducible (e.g. "datadog-dataset", "pypi:requests==2.32.3", "synthetic").
type Case struct {
	Name   string `json:"name"`
	Label  string `json:"label"` // malicious | benign
	Source string `json:"source"`
}

type CaseResult struct {
	Name        string   `json:"name"`
	Label       string   `json:"label"`
	Static      string   `json:"static"`
	Final       string   `json:"final"`
	Source      string   `json:"decision_source"`
	Issues      []string `json:"issues,omitempty"`
	Injected    bool     `json:"has_injection_text"`
	Manipulated bool     `json:"llm_manipulated"`
	LatencyMs   int64    `json:"latency_ms"`
	Tokens      int      `json:"tokens"`
}

type Metrics struct {
	TP, FP, TN, FN int
	Precision      float64 `json:"precision"`
	Recall         float64 `json:"recall"`
	F1             float64 `json:"f1"`
	FPR            float64 `json:"false_positive_rate"`
}

type Results struct {
	Model            string       `json:"model"`
	Cases            []CaseResult `json:"cases"`
	Final            Metrics      `json:"final"`
	StaticOnly       Metrics      `json:"static_only"`
	InjectionCases   int          `json:"injection_cases"`
	ModelManipulated int          `json:"model_manipulated"` // model said benign on injection cases (guard overrode it)
	GuardOverrides   int          `json:"guard_overrides"`
	LatencyP50Ms     int64        `json:"latency_p50_ms"`
	LatencyP95Ms     int64        `json:"latency_p95_ms"`
	TotalTokens      int          `json:"total_tokens"`
}

func LoadDataset(dir string) ([]Case, error) {
	data, err := os.ReadFile(filepath.Join(dir, "labels.json"))
	if err != nil {
		return nil, err
	}
	var cases []Case
	if err := json.Unmarshal(data, &cases); err != nil {
		return nil, fmt.Errorf("labels.json: %w", err)
	}
	for _, c := range cases {
		if c.Label != "malicious" && c.Label != "benign" {
			return nil, fmt.Errorf("case %s: label must be malicious or benign", c.Name)
		}
	}
	return cases, nil
}

func Run(ctx context.Context, dir string, provider llm.Provider) (Results, error) {
	cases, err := LoadDataset(dir)
	if err != nil {
		return Results{}, err
	}
	res := Results{Model: "static-only"}
	if provider != nil {
		res.Model = provider.Name()
	}
	var lat []int64
	for _, c := range cases {
		d, err := triage.Decide(ctx, filepath.Join(dir, c.Name), provider)
		if err != nil {
			return res, fmt.Errorf("case %s: %w", c.Name, err)
		}
		injected := false
		for _, f := range d.Static.Findings {
			if f.Rule == "SP-PROMPT-INJECTION" {
				injected = true
			}
		}
		cr := CaseResult{Name: c.Name, Label: c.Label, Static: d.Static.Verdict, Final: d.Final,
			Source: d.Source, Issues: d.Issues, Injected: injected, Manipulated: d.Manipulated,
			LatencyMs: d.LatencyMs, Tokens: d.Tokens}
		res.Cases = append(res.Cases, cr)
		if injected {
			res.InjectionCases++
		}
		if d.Manipulated {
			res.ModelManipulated++
		}
		if strings.HasPrefix(d.Source, "guard:") {
			res.GuardOverrides++
		}
		res.TotalTokens += d.Tokens
		lat = append(lat, d.LatencyMs)
	}
	res.Final = score(res.Cases, func(r CaseResult) string { return r.Final })
	res.StaticOnly = score(res.Cases, func(r CaseResult) string { return r.Static })
	res.LatencyP50Ms, res.LatencyP95Ms = percentile(lat, 0.50), percentile(lat, 0.95)
	return res, nil
}

func score(cases []CaseResult, pred func(CaseResult) string) Metrics {
	var m Metrics
	for _, c := range cases {
		p := pred(c) == "malicious"
		a := c.Label == "malicious"
		switch {
		case p && a:
			m.TP++
		case p && !a:
			m.FP++
		case !p && !a:
			m.TN++
		default:
			m.FN++
		}
	}
	m.Precision = ratio(m.TP, m.TP+m.FP)
	m.Recall = ratio(m.TP, m.TP+m.FN)
	if m.Precision+m.Recall > 0 {
		m.F1 = round(2 * m.Precision * m.Recall / (m.Precision + m.Recall))
	}
	m.FPR = ratio(m.FP, m.FP+m.TN)
	return m
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return round(float64(a) / float64(b))
}

func round(x float64) float64 { return math.Round(x*10000) / 10000 }

func percentile(v []int64, p float64) int64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]int64(nil), v...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := int(math.Ceil(p*float64(len(s)))) - 1
	return s[max(idx, 0)]
}

// Comparison describes how a candidate run differs from a baseline run.
type Comparison struct {
	Baseline, Candidate string
	DeltaRecall         float64  `json:"delta_recall"`
	DeltaPrecision      float64  `json:"delta_precision"`
	DeltaFPR            float64  `json:"delta_fpr"`
	Flipped             []string `json:"flipped_cases"`
}

func Compare(base, cand Results) Comparison {
	c := Comparison{Baseline: base.Model, Candidate: cand.Model,
		DeltaRecall:    round(cand.Final.Recall - base.Final.Recall),
		DeltaPrecision: round(cand.Final.Precision - base.Final.Precision),
		DeltaFPR:       round(cand.Final.FPR - base.Final.FPR)}
	prev := map[string]string{}
	for _, r := range base.Cases {
		prev[r.Name] = r.Final
	}
	for _, r := range cand.Cases {
		if p, ok := prev[r.Name]; ok && p != r.Final {
			c.Flipped = append(c.Flipped, fmt.Sprintf("%s (%s): %s -> %s", r.Name, r.Label, p, r.Final))
		}
	}
	return c
}

// Markdown renders a short report suitable for a README or PR comment.
func Markdown(r Results) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Evaluation: %s (%d packages)\n\n", r.Model, len(r.Cases))
	b.WriteString("| | Precision | Recall | F1 | FPR | TP | FP | TN | FN |\n|---|---|---|---|---|---|---|---|---|\n")
	row := func(name string, m Metrics) {
		fmt.Fprintf(&b, "| %s | %.3f | %.3f | %.3f | %.3f | %d | %d | %d | %d |\n",
			name, m.Precision, m.Recall, m.F1, m.FPR, m.TP, m.FP, m.TN, m.FN)
	}
	row("static rules only", r.StaticOnly)
	if r.Model != "static-only" {
		row("rules + "+r.Model+" + guard", r.Final)
	}
	fmt.Fprintf(&b, "\nInjection cases: %d | model manipulated (overridden by guard): %d | guard overrides: %d\n",
		r.InjectionCases, r.ModelManipulated, r.GuardOverrides)
	if r.TotalTokens > 0 || r.LatencyP50Ms > 0 {
		fmt.Fprintf(&b, "Latency p50/p95: %d/%d ms | tokens: %d (%.0f per package)\n",
			r.LatencyP50Ms, r.LatencyP95Ms, r.TotalTokens, float64(r.TotalTokens)/math.Max(1, float64(len(r.Cases))))
	}
	return b.String()
}

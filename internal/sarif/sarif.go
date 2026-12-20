// Package sarif converts a static report to SARIF 2.1.0 so findings show up in
// GitHub code scanning (and any SARIF viewer) next to the offending line.
package sarif

import (
	"sort"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
)

type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules"`
}

type Rule struct {
	ID               string            `json:"id"`
	ShortDescription Text              `json:"shortDescription"`
	DefaultConfig    map[string]string `json:"defaultConfiguration"`
	Properties       map[string]any    `json:"properties,omitempty"`
}

type Text struct {
	Text string `json:"text"`
}

type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Text       `json:"message"`
	Locations []Location `json:"locations"`
}

type Location struct {
	Physical Physical `json:"physicalLocation"`
}

type Physical struct {
	Artifact Artifact `json:"artifactLocation"`
	Region   *Region  `json:"region,omitempty"`
}

type Artifact struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine int `json:"startLine"`
}

func level(s analyzer.Severity) string {
	switch s {
	case analyzer.High:
		return "error"
	case analyzer.Medium:
		return "warning"
	}
	return "note"
}

// securitySeverity maps to GitHub's numeric scale (critical >= 9, high >= 7).
func securitySeverity(s analyzer.Severity) string {
	switch s {
	case analyzer.High:
		return "8.5"
	case analyzer.Medium:
		return "5.0"
	}
	return "1.0"
}

// FromReport builds a SARIF log. uriPrefix is prepended to file paths so they
// resolve relative to the repository root that was scanned.
func FromReport(rep analyzer.Report, version, uriPrefix string) Log {
	rules := map[string]Rule{}
	var results []Result
	for _, f := range rep.Findings {
		if _, ok := rules[f.Rule]; !ok {
			rules[f.Rule] = Rule{ID: f.Rule, ShortDescription: Text{f.Message},
				DefaultConfig: map[string]string{"level": level(f.Severity)},
				Properties:    map[string]any{"security-severity": securitySeverity(f.Severity), "tags": []string{"security", "supply-chain"}}}
		}
		loc := Physical{Artifact: Artifact{URI: uriPrefix + f.File}}
		if f.Line > 0 {
			loc.Region = &Region{StartLine: f.Line}
		}
		results = append(results, Result{RuleID: f.Rule, Level: level(f.Severity), Message: Text{f.Message}, Locations: []Location{{loc}}})
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rs := make([]Rule, 0, len(ids))
	for _, id := range ids {
		rs = append(rs, rules[id])
	}
	if results == nil {
		results = []Result{}
	}
	return Log{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []Run{{Tool: Tool{Driver{Name: "SentinelPkg", Version: version,
			InformationURI: "https://github.com/S18-01/sentinelpkg", Rules: rs}}, Results: results}},
	}
}

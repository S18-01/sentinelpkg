// Package attest turns a batch scan into an in-toto attestation predicate, so
// "every dependency in this image was scanned and none was malicious" becomes
// a signed, verifiable claim attached to the artifact (cosign attest) instead
// of a log line in CI. Admission control (e.g. Kyverno, TrustGate) then checks
// the predicate before a workload runs.
package attest

import (
	"sort"
	"time"

	"github.com/S18-01/sentinelpkg/internal/batch"
)

// PredicateType identifies this predicate's schema.
const PredicateType = "https://github.com/S18-01/sentinelpkg/predicate/scan/v1"

type Scanner struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	URI     string `json:"uri"`
}

type Package struct {
	Name    string   `json:"name"`
	SHA256  string   `json:"sha256,omitempty"`
	Verdict string   `json:"verdict"`
	Score   int      `json:"score"`
	Rules   []string `json:"rules,omitempty"`
}

type Summary struct {
	Scanned   int `json:"scanned"`
	Malicious int `json:"malicious"`
	Errors    int `json:"errors"`
}

// Predicate is the attestation body. Verdict is "pass" only if every input was
// scanned without error and none was malicious: an unscannable dependency fails closed.
type Predicate struct {
	Scanner   Scanner   `json:"scanner"`
	ScannedAt string    `json:"scannedAt"`
	Threshold int       `json:"threshold"`
	Verdict   string    `json:"verdict"`
	Summary   Summary   `json:"summary"`
	Packages  []Package `json:"packages"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Statement is an in-toto v1 statement (what cosign wraps in a DSSE envelope).
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// Build summarises results. now is injected for reproducible tests.
func Build(results []batch.Result, version string, threshold int, now time.Time) Predicate {
	p := Predicate{
		Scanner:   Scanner{Name: "sentinelpkg", Version: version, URI: "https://github.com/S18-01/sentinelpkg"},
		ScannedAt: now.UTC().Format(time.RFC3339),
		Threshold: threshold,
		Packages:  []Package{},
	}
	for _, r := range results {
		if r.DuplicateOf != "" {
			continue
		}
		if r.Error != "" {
			p.Summary.Errors++
			p.Packages = append(p.Packages, Package{Name: r.Package, SHA256: r.SHA256, Verdict: "error"})
			continue
		}
		p.Summary.Scanned++
		if r.Verdict == "malicious" {
			p.Summary.Malicious++
		}
		p.Packages = append(p.Packages, Package{Name: r.Package, SHA256: r.SHA256, Verdict: r.Verdict, Score: r.Score, Rules: r.Rules})
	}
	sort.Slice(p.Packages, func(i, j int) bool { return p.Packages[i].Name < p.Packages[j].Name })
	p.Verdict = "pass"
	if p.Summary.Malicious > 0 || p.Summary.Errors > 0 || p.Summary.Scanned == 0 {
		p.Verdict = "fail"
	}
	return p
}

// Wrap places a predicate in an in-toto statement for one subject.
func Wrap(p Predicate, name, sha256 string) Statement {
	return Statement{Type: "https://in-toto.io/Statement/v1",
		Subject:       []Subject{{Name: name, Digest: map[string]string{"sha256": sha256}}},
		PredicateType: PredicateType, Predicate: p}
}

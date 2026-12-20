package attest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/S18-01/sentinelpkg/internal/batch"
)

var now = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func TestPassOnlyWhenAllScannedAndClean(t *testing.T) {
	clean := []batch.Result{{Package: "b", SHA256: "bb", Verdict: "benign"}, {Package: "a", SHA256: "aa", Verdict: "benign"}, {Package: "a2", DuplicateOf: "a"}}
	p := Build(clean, "0.2.0", 3, now)
	if p.Verdict != "pass" || p.Summary.Scanned != 2 || p.Packages[0].Name != "a" {
		t.Fatalf("%+v", p)
	}
	bad := append(clean, batch.Result{Package: "evil", Verdict: "malicious", Score: 6, Rules: []string{"SP-SHELL-DOWNLOAD"}})
	if Build(bad, "0.2.0", 3, now).Verdict != "fail" {
		t.Fatal("malicious package must fail the attestation")
	}
	errd := append(clean, batch.Result{Package: "unreadable", Error: "gzip: invalid header"})
	if p := Build(errd, "0.2.0", 3, now); p.Verdict != "fail" || p.Summary.Errors != 1 {
		t.Fatal("an unscannable dependency must fail closed")
	}
	if Build(nil, "0.2.0", 3, now).Verdict != "fail" {
		t.Fatal("an empty scan proves nothing and must fail")
	}
}

func TestStatementShape(t *testing.T) {
	st := Wrap(Build([]batch.Result{{Package: "a", Verdict: "benign"}}, "0.2.0", 3, now), "ghcr.io/s18-01/trustgate", "abc")
	b, _ := json.Marshal(st)
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["_type"] != "https://in-toto.io/Statement/v1" || m["predicateType"] != PredicateType {
		t.Fatalf("bad statement: %s", b)
	}
	if m["predicate"].(map[string]any)["scannedAt"] != "2026-12-20T00:00:00Z" {
		t.Fatal("timestamp not RFC3339 UTC")
	}
}

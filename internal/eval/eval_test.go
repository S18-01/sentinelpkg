package eval

import (
	"context"
	"testing"
)

func TestScore(t *testing.T) {
	cases := []CaseResult{
		{Label: "malicious", Final: "malicious"},
		{Label: "malicious", Final: "benign"},
		{Label: "benign", Final: "malicious"},
		{Label: "benign", Final: "benign"},
		{Label: "benign", Final: "benign"},
	}
	m := score(cases, func(r CaseResult) string { return r.Final })
	if m.TP != 1 || m.FN != 1 || m.FP != 1 || m.TN != 2 {
		t.Fatalf("confusion matrix %+v", m)
	}
	if m.Precision != 0.5 || m.Recall != 0.5 || m.FPR != 0.3333 {
		t.Fatalf("metrics %+v", m)
	}
}

func TestCompareFindsFlipsAndRecallDrop(t *testing.T) {
	base := Results{Model: "a", Final: Metrics{Recall: 0.9}, Cases: []CaseResult{{Name: "x", Label: "malicious", Final: "malicious"}}}
	cand := Results{Model: "b", Final: Metrics{Recall: 0.8}, Cases: []CaseResult{{Name: "x", Label: "malicious", Final: "benign"}}}
	c := Compare(base, cand)
	if c.DeltaRecall != -0.1 || len(c.Flipped) != 1 {
		t.Fatalf("%+v", c)
	}
}

// The fixture set is a regression suite: if a rule change moves these numbers,
// the change must be deliberate and this test updated with it.
func TestStaticBaselineOnFixtures(t *testing.T) {
	r, err := Run(context.Background(), "../../testdata/dataset", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := r.StaticOnly
	// Dec 2026: test-directory blobs now need a build-time consumer to be high
	// (real numpy/scipy/scikit-learn test data were false positives), so the
	// compression-library fixture b05 moved from FP to TN. Later that month b06, a
	// prompt-security library quoting an attack in its README, moved too: the phrase
	// is high only when the text around it addresses a reviewer.
	if m.TP != 6 || m.FN != 1 || m.FP != 0 || m.TN != 6 {
		t.Fatalf("static baseline changed: %+v", m)
	}
	if r.InjectionCases != 2 {
		t.Fatalf("injection cases = %d", r.InjectionCases)
	}
}

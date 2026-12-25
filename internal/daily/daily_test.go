package daily

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/S18-01/sentinelpkg/internal/batch"
)

func bad(name string, score int, rules ...string) Item {
	return Item{"pypi", name, batch.Result{Package: name, Verdict: "malicious", Score: score, Rules: rules, Files: 3, SHA256: "ab"}}
}

func TestPublicSummaryNeverNamesAPackage(t *testing.T) {
	now := time.Date(2026, 12, 25, 6, 0, 0, 0, time.UTC)
	items := []Item{bad("innocent-author-lib==1.0", 80, "SP-SHELL-DOWNLOAD"), bad("other-lib==2.0", 95, "SP-SHELL-DOWNLOAD", "SP-INSTALL-HOOK"),
		{"npm", "fine", batch.Result{Package: "fine", Verdict: "benign", Files: 2}}, {"npm", "huge", batch.Result{Package: "huge", Error: "huge exceeds 1 bytes"}}}
	p := Merge(Public{}, items, nil, "0.2.0", 50, now)
	b, _ := json.Marshal(p)
	for _, name := range []string{"innocent", "other-lib", "fine", "huge"} {
		if strings.Contains(string(b), name) {
			t.Fatalf("public summary names %q: %s", name, b)
		}
	}
	d := p.Days[0]
	if d.PyPI != 2 || d.NPM != 1 || d.Scanned != 3 || d.Skipped != 1 || d.Flagged != 2 || d.Files != 8 || p.Total.Scanned != 3 {
		t.Fatalf("counts: %+v %+v", d, p.Total)
	}
	if len(p.Signals) != 2 || p.Signals[0][0] != "SP-SHELL-DOWNLOAD" || p.Signals[0][1] != 2 {
		t.Fatalf("signals: %v", p.Signals)
	}
	if r := Review(items); len(r) != 2 || r[0].Package != "other-lib==2.0" {
		t.Fatalf("review: %v", r)
	}
}

func TestDaysAddUpAndOldOnesRollOff(t *testing.T) {
	start := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	var p Public
	for i := range 40 {
		for range 2 { // two runs a day belong to one day
			b, _ := json.Marshal(p) // as it is stored between runs
			p = Public{}
			if err := json.Unmarshal(b, &p); err != nil {
				t.Fatal(err)
			}
			p = Merge(p, []Item{bad("x", 90, "SP-RAW-IP-URL")}, nil, "v", 50, start.AddDate(0, 0, i))
		}
	}
	if len(p.Days) != keepDays || p.Days[0].Day != "2027-01-09" || p.Days[0].Scanned != 2 || p.Total.Scanned != 80 || p.Since != "2026-12-01" {
		t.Fatalf("%d days, first %+v, total %+v, since %s", len(p.Days), p.Days[0], p.Total, p.Since)
	}
}

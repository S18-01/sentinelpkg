package sarif

import (
	"encoding/json"
	"testing"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
)

func TestFromReport(t *testing.T) {
	rep := analyzer.Report{Findings: []analyzer.Finding{
		{Rule: "SP-SHELL-DOWNLOAD", Severity: analyzer.High, File: "package.json", Line: 4, Message: "pipes a download into a shell"},
		{Rule: "SP-SHELL-DOWNLOAD", Severity: analyzer.High, File: "setup.js", Line: 9, Message: "pipes a download into a shell"},
		{Rule: "SP-LARGE-FILE", Severity: analyzer.Info, File: "blob.bin", Message: "skipped"},
	}}
	log := FromReport(rep, "0.2.0", "vendor/x/")
	b, _ := json.Marshal(log)
	var back Log
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	run := back.Runs[0]
	if back.Version != "2.1.0" || len(run.Tool.Driver.Rules) != 2 || len(run.Results) != 3 {
		t.Fatalf("rules deduped, all results kept: %s", b)
	}
	r := run.Results[0]
	if r.Level != "error" || r.Locations[0].Physical.Artifact.URI != "vendor/x/package.json" || r.Locations[0].Physical.Region.StartLine != 4 {
		t.Fatalf("bad result: %+v", r)
	}
	if run.Results[2].Locations[0].Physical.Region != nil {
		t.Fatal("line 0 must omit the region")
	}
	if FromReport(analyzer.Report{}, "x", "").Runs[0].Results == nil {
		t.Fatal("results must be an empty array, not null, for SARIF validators")
	}
}

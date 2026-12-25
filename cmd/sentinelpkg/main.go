// Command sentinelpkg detects malicious npm/PyPI packages with static rules,
// an optional LLM reviewer, and guardrails that keep the reviewer honest.
//
//	sentinelpkg scan <extracted-package-dir> [--llm] [--json]
//	sentinelpkg diff <old-version-dir> <new-version-dir>
//	sentinelpkg eval --dataset <dir> [--llm] [--out results.json] [--min-recall 0.9] [--max-fpr 0.05]
//	sentinelpkg compare <baseline.json> <candidate.json> [--max-recall-drop 0.02]
//	sentinelpkg batch <dir-of-packages-or-archives> [--workers N] [--out results.jsonl] [--summary s.json]
//	sentinelpkg attest <results.jsonl> [--subject NAME --digest SHA256]
//	sentinelpkg fetch --ecosystem pypi|npm --top N --out corpus/
//	sentinelpkg watch [--interval 60s] [--out watch.jsonl] [--once]
//	sentinelpkg daily --public watch.json --review review.json [--previous watch.json]
//
// scan also accepts an archive (.tgz, .tar.gz, .whl, .zip) and --format sarif.
//
// LLM settings come from SENTINEL_LLM_MODEL, SENTINEL_LLM_BASE_URL (default
// Ollama at http://localhost:11434/v1) and SENTINEL_LLM_API_KEY.
//
// Never run this on a machine you care about with real malware samples: it does
// not execute package code, but extracted samples are still live malware.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
	"github.com/S18-01/sentinelpkg/internal/archive"
	"github.com/S18-01/sentinelpkg/internal/eval"
	"github.com/S18-01/sentinelpkg/internal/llm"
	"github.com/S18-01/sentinelpkg/internal/sarif"
	"github.com/S18-01/sentinelpkg/internal/triage"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var code int
	switch os.Args[1] {
	case "scan":
		code = cmdScan(os.Args[2:])
	case "diff":
		code = cmdDiff(os.Args[2:])
	case "eval":
		code = cmdEval(os.Args[2:])
	case "compare":
		code = cmdCompare(os.Args[2:])
	case "batch":
		code = cmdBatch(os.Args[2:])
	case "attest":
		code = cmdAttest(os.Args[2:])
	case "fetch":
		code = cmdFetch(os.Args[2:])
	case "watch":
		code = cmdWatch(os.Args[2:])
	case "daily":
		code = cmdDaily(os.Args[2:])
	case "version":
		fmt.Println("sentinelpkg", Version)
	default:
		usage()
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sentinelpkg scan|diff|eval|compare|batch|attest|fetch|watch|daily|version ... (see package doc)")
	os.Exit(2)
}

func provider(enabled bool) llm.Provider {
	if !enabled {
		return nil
	}
	p, err := llm.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "llm:", err)
		os.Exit(2)
	}
	return p
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	useLLM := fs.Bool("llm", false, "add LLM review")
	asJSON := fs.Bool("json", false, "JSON output")
	format := fs.String("format", "text", "text | json | sarif")
	_ = fs.Parse(reorderFlags(args, "format"))
	if fs.NArg() != 1 {
		usage()
	}
	root := fs.Arg(0)
	if st, err := os.Stat(root); err == nil && !st.IsDir() && archive.Supported(root) {
		dir, err := archive.Extract(root, batchLimits())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		defer archive.Cleanup(dir)
		root = dir
	}
	d, err := triage.Decide(context.Background(), root, provider(*useLLM))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *asJSON {
		*format = "json"
	}
	switch *format {
	case "json":
		printJSON(d)
	case "sarif":
		printJSON(sarif.FromReport(d.Static, Version, ""))
	default:
		fmt.Printf("%s: %s (score %d, decided by %s)\n", d.Static.Package, d.Final, d.Static.Score, d.Source)
		for _, f := range d.Static.Findings {
			if f.Severity != analyzer.Info {
				fmt.Printf("  [%s] %s %s:%d  %s\n", f.Severity, f.Rule, f.File, f.Line, f.Message)
			}
		}
		for _, i := range d.Issues {
			fmt.Println("  guard:", i)
		}
	}
	if d.Final == "malicious" {
		return 1
	}
	return 0
}

func cmdDiff(args []string) int {
	if len(args) != 2 {
		usage()
	}
	oldRep, err1 := analyzer.Analyze(args[0])
	newRep, err2 := analyzer.Analyze(args[1])
	if err1 != nil || err2 != nil {
		fmt.Fprintln(os.Stderr, err1, err2)
		return 2
	}
	added := analyzer.Diff(oldRep, newRep)
	printJSON(map[string]any{"old": oldRep.Package, "new": newRep.Package, "new_behaviour": added})
	if len(added) > 0 {
		return 1
	}
	return 0
}

func cmdEval(args []string) int {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	dataset := fs.String("dataset", "testdata/dataset", "dataset directory with labels.json")
	useLLM := fs.Bool("llm", false, "add LLM review")
	out := fs.String("out", "", "write full results JSON here")
	minRecall := fs.Float64("min-recall", 0, "fail if recall is below this")
	maxFPR := fs.Float64("max-fpr", 1, "fail if false positive rate is above this")
	_ = fs.Parse(args)
	res, err := eval.Run(context.Background(), *dataset, provider(*useLLM))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Print(eval.Markdown(res))
	if *out != "" {
		b, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	if res.Final.Recall < *minRecall || res.Final.FPR > *maxFPR {
		fmt.Fprintf(os.Stderr, "quality gate failed: recall %.3f (min %.3f), FPR %.3f (max %.3f)\n",
			res.Final.Recall, *minRecall, res.Final.FPR, *maxFPR)
		return 1
	}
	return 0
}

func cmdCompare(args []string) int {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	maxDrop := fs.Float64("max-recall-drop", 0.02, "fail if recall drops by more than this")
	_ = fs.Parse(reorder(args))
	if fs.NArg() != 2 {
		usage()
	}
	var base, cand eval.Results
	for i, r := range []*eval.Results{&base, &cand} {
		b, err := os.ReadFile(fs.Arg(i))
		if err == nil {
			err = json.Unmarshal(b, r)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	c := eval.Compare(base, cand)
	printJSON(c)
	if -c.DeltaRecall > *maxDrop {
		fmt.Fprintf(os.Stderr, "regression: recall dropped by %.3f\n", -c.DeltaRecall)
		return 1
	}
	return 0
}

// reorder lets flags appear after positional arguments.
func reorder(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		if len(args[i]) > 1 && args[i][0] == '-' {
			flags = append(flags, args[i])
			if i+1 < len(args) && args[i+1][0] != '-' && (args[i] == "--max-recall-drop" || args[i] == "-max-recall-drop") {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, args[i])
	}
	return append(flags, pos...)
}

// reorderFlags lets flags appear after positional arguments; valueFlags take a value.
func reorderFlags(args []string, valueFlags ...string) []string {
	takes := map[string]bool{}
	for _, f := range valueFlags {
		takes["-"+f], takes["--"+f] = true, true
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			if takes[a] && !strings.Contains(a, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func batchLimits() archive.Limits { return archive.DefaultLimits }

func readLines(p string) ([]string, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
	"github.com/S18-01/sentinelpkg/internal/attest"
	"github.com/S18-01/sentinelpkg/internal/batch"
	"github.com/S18-01/sentinelpkg/internal/registry"
)

// Version is reported in SARIF and attestations.
const Version = "0.2.0"

// sentinelpkg batch <dir> [--workers N] [--out results.jsonl] [--summary summary.json]
func cmdBatch(args []string) int {
	fs := flag.NewFlagSet("batch", flag.ExitOnError)
	workers := fs.Int("workers", 0, "concurrent workers (default: CPU count)")
	out := fs.String("out", "", "write one JSON result per line here (default stdout)")
	sumOut := fs.String("summary", "", "write the run summary JSON here")
	_ = fs.Parse(reorderFlags(args, "workers", "out", "summary"))
	if fs.NArg() != 1 {
		usage()
	}
	inputs, err := batch.Inputs(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	w := bufio.NewWriter(os.Stdout)
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		defer f.Close()
		w = bufio.NewWriter(f)
	}
	defer w.Flush()
	enc := json.NewEncoder(w)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	sum := batch.Run(ctx, inputs, batch.Options{Workers: *workers}, func(r batch.Result) { _ = enc.Encode(r) })
	w.Flush()
	b, _ := json.MarshalIndent(sum, "", "  ")
	fmt.Fprintln(os.Stderr, string(b))
	if *sumOut != "" {
		_ = os.WriteFile(*sumOut, b, 0o644)
	}
	if sum.Malicious > 0 {
		return 1
	}
	return 0
}

func readResults(p string) ([]batch.Result, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []batch.Result
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var r batch.Result
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// sentinelpkg attest <results.jsonl> [--subject NAME --digest SHA256] > predicate.json
// Without --subject it prints the bare predicate (what `cosign attest --predicate` takes).
func cmdAttest(args []string) int {
	fs := flag.NewFlagSet("attest", flag.ExitOnError)
	subject := fs.String("subject", "", "subject name (prints a full in-toto statement)")
	digest := fs.String("digest", "", "subject sha256 (hex)")
	_ = fs.Parse(reorderFlags(args, "subject", "digest"))
	if fs.NArg() != 1 {
		usage()
	}
	res, err := readResults(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	p := attest.Build(res, Version, analyzer.MaliciousThreshold, time.Now())
	if *subject != "" {
		printJSON(attest.Wrap(p, *subject, *digest))
	} else {
		printJSON(p)
	}
	fmt.Fprintf(os.Stderr, "predicate %s: %s (%d scanned, %d malicious, %d errors)\n",
		attest.PredicateType, p.Verdict, p.Summary.Scanned, p.Summary.Malicious, p.Summary.Errors)
	if p.Verdict != "pass" {
		return 1
	}
	return 0
}

// sentinelpkg fetch --ecosystem pypi|npm (--top N [--list URL] | --names file) --out DIR
// Downloads artifacts (digest-verified) for a large-scale false-positive measurement.
func cmdFetch(args []string) int {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	eco := fs.String("ecosystem", "pypi", "pypi or npm")
	top := fs.Int("top", 0, "fetch the N most-downloaded packages")
	list := fs.String("list", "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json", "PyPI top-packages JSON")
	names := fs.String("names", "", "file with one package name per line (instead of --top)")
	outDir := fs.String("out", "corpus", "download directory")
	_ = fs.Parse(args)
	c := registry.New()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var pkgs []string
	var err error
	switch {
	case *names != "":
		pkgs, err = readLines(*names)
	case *top > 0 && *eco == "npm":
		pkgs, err = c.TopNPM(ctx, *top)
	case *top > 0:
		pkgs, err = c.TopPyPI(ctx, *list, *top)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ok, failed := 0, 0
	for i, name := range pkgs {
		if ctx.Err() != nil {
			break
		}
		var a registry.Artifact
		if *eco == "npm" {
			a, err = c.NPMArtifact(ctx, name, "")
		} else {
			a, err = c.PyPIArtifact(ctx, name, "")
		}
		if err == nil {
			if _, statErr := os.Stat(filepath.Join(*outDir, a.LocalName())); statErr == nil {
				ok++
				continue // resumable: already downloaded and verified
			}
			_, err = c.Download(ctx, a, *outDir)
		}
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "[%d/%d] %s: %v\n", i+1, len(pkgs), name, err)
			continue
		}
		ok++
		if ok%50 == 0 {
			fmt.Fprintf(os.Stderr, "[%d/%d] downloaded %d\n", i+1, len(pkgs), ok)
		}
	}
	fmt.Fprintf(os.Stderr, "done: %d downloaded or present, %d failed, in %s\n", ok, failed, *outDir)
	return 0
}

// sentinelpkg watch [--interval 60s] [--out alerts.jsonl] [--once]
// Polls PyPI's newest-releases feed, downloads each new release, scans it and
// streams results; malicious verdicts are also printed to stderr as alerts.
func cmdWatch(args []string) int {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	interval := fs.Duration("interval", 60*time.Second, "poll interval")
	out := fs.String("out", "watch.jsonl", "append results here")
	once := fs.Bool("once", false, "poll once and exit")
	base := fs.String("pypi", "https://pypi.org", "PyPI base URL")
	_ = fs.Parse(args)
	c := registry.New()
	c.PyPIBase = *base
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	seen := map[registry.Release]bool{}
	for {
		n, alerts := watchOnce(ctx, c, seen, enc)
		fmt.Fprintf(os.Stderr, "%s scanned %d new releases, %d flagged\n", time.Now().Format(time.TimeOnly), n, alerts)
		if *once || ctx.Err() != nil {
			return 0
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*interval):
		}
	}
}

func watchOnce(ctx context.Context, c *registry.Client, seen map[registry.Release]bool, enc *json.Encoder) (int, int) {
	rels, err := c.PyPIRecent(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "feed:", err)
		return 0, 0
	}
	dir, err := os.MkdirTemp("", "sentinelpkg-watch-")
	if err != nil {
		return 0, 0
	}
	defer os.RemoveAll(dir)
	n, alerts := 0, 0
	for _, r := range rels {
		if seen[r] || ctx.Err() != nil {
			continue
		}
		seen[r] = true
		a, err := c.PyPIArtifact(ctx, r.Name, r.Version)
		var res batch.Result
		if err == nil {
			var p string
			if p, err = c.Download(ctx, a, dir); err == nil {
				res = batch.ScanOne(p, batchLimits())
				os.Remove(p)
			}
		}
		if err != nil {
			res = batch.Result{Input: r.Name + "==" + r.Version, Package: r.Name, Error: err.Error()}
		}
		res.Package = r.Name + "==" + r.Version
		_ = enc.Encode(res)
		n++
		if res.Verdict == "malicious" {
			alerts++
			fmt.Fprintf(os.Stderr, "ALERT %s score %d rules %v\n", res.Package, res.Score, res.Rules)
		}
	}
	return n, alerts
}

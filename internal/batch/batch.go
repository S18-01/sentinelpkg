// Package batch scans many packages concurrently: extracted directories or
// distribution archives (.tgz, .tar.gz, .whl, .zip). Archives are deduplicated
// by SHA-256 so a mirror with repeated artifacts is scanned once, results are
// streamed as they finish, and the summary reports throughput and latency
// percentiles so the scanner's cost at registry scale is measured, not guessed.
package batch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
	"github.com/S18-01/sentinelpkg/internal/archive"
)

// Result is one scanned input. Rules lists non-info findings only.
type Result struct {
	Input       string   `json:"input"`
	SHA256      string   `json:"sha256,omitempty"`
	Package     string   `json:"package"`
	Verdict     string   `json:"verdict,omitempty"` // malicious | benign
	Score       int      `json:"score"`
	Rules       []string `json:"rules,omitempty"`
	Files       int      `json:"files_scanned"`
	DurationMs  float64  `json:"duration_ms"`
	DuplicateOf string   `json:"duplicate_of,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Summary aggregates a run.
type Summary struct {
	Inputs       int     `json:"inputs"`
	Scanned      int     `json:"scanned"`
	Duplicates   int     `json:"duplicates"`
	Errors       int     `json:"errors"`
	Malicious    int     `json:"malicious"`
	Benign       int     `json:"benign"`
	Workers      int     `json:"workers"`
	WallSeconds  float64 `json:"wall_seconds"`
	PerSecond    float64 `json:"packages_per_second"`
	P50Ms        float64 `json:"p50_ms"`
	P95Ms        float64 `json:"p95_ms"`
	P99Ms        float64 `json:"p99_ms"`
	FilesScanned int     `json:"files_scanned"`
}

// Options configure a run.
type Options struct {
	Workers int
	Limits  archive.Limits
}

// Inputs lists scannable children of dir: subdirectories and supported archives, sorted.
func Inputs(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() || (e.Type().IsRegular() && archive.Supported(e.Name())) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ScanOne analyses a directory or archive.
func ScanOne(input string, lim archive.Limits) (r Result) {
	start := time.Now()
	r = Result{Input: input, Package: filepath.Base(input)}
	defer func() { r.DurationMs = float64(time.Since(start).Microseconds()) / 1000 }()
	root := input
	if st, err := os.Stat(input); err != nil {
		r.Error = err.Error()
		return r
	} else if !st.IsDir() {
		sum, err := fileSHA256(input)
		if err != nil {
			r.Error = err.Error()
			return r
		}
		r.SHA256 = sum
		dir, err := archive.Extract(input, lim)
		if err != nil {
			r.Error = err.Error()
			return r
		}
		defer archive.Cleanup(dir)
		root = dir
	}
	rep, err := analyzer.Analyze(root)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.Verdict, r.Score, r.Files = rep.Verdict, rep.Score, rep.Files
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		if f.Severity != analyzer.Info && !seen[f.Rule] {
			seen[f.Rule] = true
			r.Rules = append(r.Rules, f.Rule)
		}
	}
	return r
}

// Run scans inputs with a worker pool and calls emit (serialised) for each
// result in completion order. Cancelling ctx stops dispatching new work.
func Run(ctx context.Context, inputs []string, opt Options, emit func(Result)) Summary {
	if opt.Workers <= 0 {
		opt.Workers = runtime.NumCPU()
	}
	if opt.Limits == (archive.Limits{}) {
		opt.Limits = archive.DefaultLimits
	}
	start := time.Now()
	sum := Summary{Inputs: len(inputs), Workers: opt.Workers}

	// Dedupe archives by content hash before dispatch; directories are always scanned.
	type job struct{ input, dupOf string }
	jobs := make([]job, 0, len(inputs))
	firstByHash := map[string]string{}
	for _, in := range inputs {
		if st, err := os.Stat(in); err == nil && !st.IsDir() {
			if h, err := fileSHA256(in); err == nil {
				if first, ok := firstByHash[h]; ok {
					jobs = append(jobs, job{in, first})
					continue
				}
				firstByHash[h] = in
			}
		}
		jobs = append(jobs, job{input: in})
	}

	var mu sync.Mutex
	var lat []float64
	record := func(r Result) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.DuplicateOf != "":
			sum.Duplicates++
		case r.Error != "":
			sum.Errors++
		default:
			sum.Scanned++
			sum.FilesScanned += r.Files
			lat = append(lat, r.DurationMs)
			if r.Verdict == "malicious" {
				sum.Malicious++
			} else {
				sum.Benign++
			}
		}
		if emit != nil {
			emit(r)
		}
	}

	ch := make(chan job)
	var wg sync.WaitGroup
	for w := 0; w < opt.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				if j.dupOf != "" {
					record(Result{Input: j.input, Package: filepath.Base(j.input), DuplicateOf: j.dupOf})
					continue
				}
				record(ScanOne(j.input, opt.Limits))
			}
		}()
	}
dispatch:
	for _, j := range jobs {
		select {
		case <-ctx.Done():
			break dispatch
		case ch <- j:
		}
	}
	close(ch)
	wg.Wait()

	sum.WallSeconds = time.Since(start).Seconds()
	if sum.WallSeconds > 0 {
		sum.PerSecond = float64(sum.Scanned) / sum.WallSeconds
	}
	sort.Float64s(lat)
	sum.P50Ms, sum.P95Ms, sum.P99Ms = pct(lat, .50), pct(lat, .95), pct(lat, .99)
	return sum
}

// pct uses the nearest-rank method on a sorted slice.
func pct(s []float64, p float64) float64 {
	if len(s) == 0 {
		return 0
	}
	i := int(float64(len(s))*p+0.999999) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(s) {
		i = len(s) - 1
	}
	return s[i]
}

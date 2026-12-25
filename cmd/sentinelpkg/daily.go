package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"time"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
	"github.com/S18-01/sentinelpkg/internal/batch"
	"github.com/S18-01/sentinelpkg/internal/daily"
	"github.com/S18-01/sentinelpkg/internal/registry"
)

// sentinelpkg daily --public watch.json --review review.json [--previous watch.json] [--npm N]
// Scans the newest PyPI and npm packages. Nothing is installed or run. The public file has
// counts only; flagged names go to the review file for a person to check.
func cmdDaily(args []string) int {
	fs := flag.NewFlagSet("daily", flag.ExitOnError)
	public := fs.String("public", "watch.json", "public summary, without package names")
	review := fs.String("review", "review.json", "flagged packages by name, for a person to check")
	previous := fs.String("previous", "", "summary published before, to add to")
	confirmedPath := fs.String("confirmed", "watch/confirmed.json", "packages a person has confirmed and reported")
	npm := fs.Int("npm", 150, "newest npm packages to scan")
	keep := fs.String("keep", "", "keep the downloaded archives in this directory, to scan them again")
	budget := fs.Duration("budget", 20*time.Minute, "stop starting new scans after this long")
	workers := fs.Int("workers", 6, "concurrent downloads")
	_ = fs.Parse(args)

	var prev daily.Public
	if err := readJSON(*previous, &prev); err != nil {
		fmt.Fprintln(os.Stderr, "previous summary:", err) // starting over would lose the history
		return 2
	}
	var confirmed []daily.Confirmed
	if err := readJSON(*confirmedPath, &confirmed); err != nil {
		fmt.Fprintln(os.Stderr, "confirmed list:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *budget)
	defer cancel()
	c := registry.New()
	c.MaxDownload = 40 << 20

	type job struct {
		eco string
		rel registry.Release
	}
	var jobs []job
	seen := map[string]bool{}
	add := func(eco string, rels []registry.Release, err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, eco, "feed:", err)
		}
		n := 0
		for _, r := range rels {
			if k := eco + "/" + r.Name; !seen[k] {
				seen[k] = true
				jobs = append(jobs, job{eco, r})
				n++
			}
		}
		fmt.Fprintf(os.Stderr, "%s feed: %d packages\n", eco, n)
	}
	fresh, err := c.PyPINew(ctx)
	add("pypi", fresh, err)
	updated, err := c.PyPIRecent(ctx)
	add("pypi", updated, err)
	changed, err := c.NPMRecent(ctx, *npm)
	add("npm", changed, err)
	if len(jobs) == 0 {
		fmt.Fprintln(os.Stderr, "no feed could be read")
		return 2
	}

	dir, err := os.MkdirTemp("", "sentinelpkg-daily-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(dir) // the temporary one, whatever dir becomes below
	if *keep != "" {
		if err := os.MkdirAll(*keep, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		dir = *keep
	}
	queue := make(chan job)
	var mu sync.Mutex
	var items []daily.Item
	var wg sync.WaitGroup
	for range max(1, *workers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range queue {
				it := scanRelease(ctx, c, dir, j.eco, j.rel, *keep != "")
				mu.Lock()
				items = append(items, it)
				mu.Unlock()
			}
		}()
	}
	for _, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		queue <- j
	}
	close(queue)
	wg.Wait()

	sum := daily.Merge(prev, items, confirmed, Version, analyzer.MaliciousThreshold, time.Now())
	if sum.Days[0].Scanned == 0 {
		fmt.Fprintln(os.Stderr, "nothing could be scanned")
		return 2
	}
	if err := errors.Join(writeJSON(*public, sum), writeJSON(*review, daily.Review(items))); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	d := sum.Days[0]
	fmt.Printf("%s: scanned %d (PyPI %d, npm %d, %d files), skipped %d, flagged for review %d\n", d.Day, d.Scanned, d.PyPI, d.NPM, d.Files, d.Skipped, d.Flagged)
	return 0
}

func scanRelease(ctx context.Context, c *registry.Client, dir, eco string, r registry.Release, keep bool) daily.Item {
	it := daily.Item{Registry: eco, Name: r.Name}
	var a registry.Artifact
	var err error
	if eco == "npm" {
		a, err = c.NPMArtifact(ctx, r.Name, r.Version)
	} else {
		a, err = c.PyPIArtifact(ctx, r.Name, r.Version)
	}
	if err == nil {
		it.Name = r.Name + "@" + a.Version
		var p string
		if p, err = c.Download(ctx, a, dir); err == nil {
			it.Result = batch.ScanOne(p, batchLimits())
			if !keep {
				os.Remove(p)
			}
		}
	}
	if err != nil {
		it.Result = batch.Result{Error: err.Error()}
	}
	return it
}

// readJSON leaves v alone when there is no path or no file yet.
func readJSON(path string, v any) error {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Package daily turns one day's scan of brand-new packages into two records.
//
// The public summary holds only counts and rule names. A flag from an automatic
// scanner is a reason to look, not a verdict, so naming a package in public would
// accuse its author on the strength of a rule. Names go to the private review list
// instead, and reach the public summary only after a person has confirmed them.
package daily

import (
	"sort"
	"time"

	"github.com/S18-01/sentinelpkg/internal/batch"
)

const (
	keepDays   = 30
	maxSignals = 6
	malicious  = "malicious"
)

// Day is one day of scanning.
type Day struct {
	Day     string         `json:"day"` // YYYY-MM-DD, UTC
	PyPI    int            `json:"pypi"`
	NPM     int            `json:"npm"`
	Scanned int            `json:"scanned"`
	Files   int            `json:"files"`
	Skipped int            `json:"skipped"` // too large, withdrawn or unreadable
	Flagged int            `json:"flagged"`
	Signals map[string]int `json:"signals,omitempty"` // rules seen on flagged packages
}

// Confirmed is a package a person has checked and reported.
type Confirmed struct {
	Registry string `json:"registry"`
	Name     string `json:"name"`
	Day      string `json:"day"`
	What     string `json:"what"`
	Report   string `json:"report,omitempty"` // public advisory or report link
}

// Total covers every day since the watch began, including days no longer listed.
type Total struct {
	Scanned int `json:"scanned"`
	Files   int `json:"files"`
	Flagged int `json:"flagged"`
}

// Public is the file the websites read.
type Public struct {
	Updated   time.Time   `json:"updated"`
	Since     string      `json:"since"`
	Engine    string      `json:"engine"`
	Threshold int         `json:"threshold"`
	Total     Total       `json:"total"`
	Days      []Day       `json:"days"` // newest first
	Signals   [][2]any    `json:"signals"`
	Confirmed []Confirmed `json:"confirmed"`
}

// Item is one scanned package.
type Item struct {
	Registry string
	Name     string
	Result   batch.Result
}

// Finding is one entry of the private review list.
type Finding struct {
	Registry string   `json:"registry"`
	Package  string   `json:"package"`
	SHA256   string   `json:"sha256"`
	Score    int      `json:"score"`
	Rules    []string `json:"rules"`
}

// Review lists the flagged packages by name, highest score first.
func Review(items []Item) []Finding {
	out := []Finding{}
	for _, it := range items {
		if it.Result.Error == "" && it.Result.Verdict == malicious {
			out = append(out, Finding{it.Registry, it.Name, it.Result.SHA256, it.Result.Score, it.Result.Rules})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

// Merge adds the scan to what was published before. A second run on the same day adds to that day.
func Merge(prev Public, items []Item, confirmed []Confirmed, engine string, threshold int, now time.Time) Public {
	today := now.UTC().Format(time.DateOnly)
	d := Day{Day: today, Signals: map[string]int{}}
	rest := []Day{}
	for _, old := range prev.Days {
		if old.Day != today {
			rest = append(rest, old)
			continue
		}
		d = old
		if d.Signals == nil {
			d.Signals = map[string]int{}
		}
	}
	p := Public{Updated: now.UTC().Truncate(time.Second), Since: prev.Since, Engine: engine, Threshold: threshold, Total: prev.Total, Confirmed: confirmed}
	if p.Since == "" {
		p.Since = today
	}
	if p.Confirmed == nil {
		p.Confirmed = []Confirmed{}
	}
	for _, it := range items {
		if it.Result.Error != "" {
			d.Skipped++
			continue
		}
		if it.Registry == "npm" {
			d.NPM++
		} else {
			d.PyPI++
		}
		d.Scanned++
		d.Files += it.Result.Files
		p.Total.Scanned++
		p.Total.Files += it.Result.Files
		if it.Result.Verdict == malicious {
			d.Flagged++
			p.Total.Flagged++
			for _, r := range it.Result.Rules {
				d.Signals[r]++
			}
		}
	}
	p.Days = append([]Day{d}, rest...)
	sort.SliceStable(p.Days, func(i, j int) bool { return p.Days[i].Day > p.Days[j].Day })
	if len(p.Days) > keepDays {
		p.Days = p.Days[:keepDays]
	}
	sum := map[string]int{}
	for _, day := range p.Days {
		for r, n := range day.Signals {
			sum[r] += n
		}
	}
	names := make([]string, 0, len(sum))
	for r := range sum {
		names = append(names, r)
	}
	sort.Slice(names, func(i, j int) bool {
		if sum[names[i]] != sum[names[j]] {
			return sum[names[i]] > sum[names[j]]
		}
		return names[i] < names[j]
	})
	p.Signals = [][2]any{}
	for _, r := range names[:min(len(names), maxSignals)] {
		p.Signals = append(p.Signals, [2]any{r, sum[r]})
	}
	return p
}

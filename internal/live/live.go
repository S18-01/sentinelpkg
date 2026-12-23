// Package live holds the state behind the in-browser demo: packages are opened
// from an archive or from edited text, scanned with the same rules as the
// command line, and compared version to version. It has no browser dependency,
// so it is tested like any other package; cmd/wasm is a thin wrapper.
package live

import (
	"bytes"
	"errors"
	"sort"
	"unicode/utf8"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
	"github.com/S18-01/sentinelpkg/internal/archive"
)

// Limits are tighter than the command line's: everything is held in the
// memory of a visitor's browser tab.
var Limits = archive.Limits{MaxTotalBytes: 128 << 20, MaxFileBytes: 64 << 20, MaxEntries: 12000}

const (
	maxOpen     = 4         // packages kept at once
	maxReadBack = 256 << 10 // bytes of one file returned for display
)

var ErrNotOpen = errors.New("package is not open")

// File describes one file of an open package.
type File struct {
	Path string `json:"path"`
	Size int    `json:"size"`
}

// Opened is the result of opening a package.
type Opened struct {
	Report    analyzer.Report `json:"report"`
	Files     []File          `json:"files"`
	Threshold int             `json:"threshold"`
}

// Change is the difference between two open packages.
type Change struct {
	NewFindings []analyzer.Finding `json:"new_findings"`
	Added       []string           `json:"added"`
	Removed     []string           `json:"removed"`
	Modified    []string           `json:"modified"`
}

type pkg struct {
	files map[string][]byte
	rep   analyzer.Report
}

// Session keeps the open packages.
type Session struct {
	pkgs  map[string]pkg
	order []string
}

func NewSession() *Session { return &Session{pkgs: map[string]pkg{}} }

// OpenArchive unpacks (never installs) an archive and scans it.
func (s *Session) OpenArchive(id, filename string, data []byte) (Opened, error) {
	files, err := archive.ExtractMemory(filename, data, Limits)
	if err != nil {
		return Opened{}, err
	}
	return s.open(id, filename, files), nil
}

// OpenText scans files typed in an editor.
func (s *Session) OpenText(id string, text map[string]string) Opened {
	files := make(map[string][]byte, len(text))
	for p, t := range text {
		files[p] = []byte(t)
	}
	return s.open(id, id, files)
}

func (s *Session) open(id, name string, files map[string][]byte) Opened {
	rep := analyzer.AnalyzeFiles(name, files)
	if rep.Findings == nil {
		rep.Findings = []analyzer.Finding{}
	}
	if _, ok := s.pkgs[id]; !ok {
		s.order = append(s.order, id)
		if len(s.order) > maxOpen {
			delete(s.pkgs, s.order[0])
			s.order = s.order[1:]
		}
	}
	s.pkgs[id] = pkg{files, rep}
	out := Opened{Report: rep, Files: make([]File, 0, len(files)), Threshold: analyzer.MaliciousThreshold}
	for p, d := range files {
		out.Files = append(out.Files, File{p, len(d)})
	}
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].Path < out.Files[j].Path })
	return out
}

// Read returns the start of a text file for display.
func (s *Session) Read(id, path string) (string, error) {
	p, ok := s.pkgs[id]
	if !ok {
		return "", ErrNotOpen
	}
	d := p.files[path]
	if len(d) > maxReadBack {
		d = d[:maxReadBack]
	}
	if bytes.IndexByte(d, 0) >= 0 {
		return "", errors.New("binary file")
	}
	if !utf8.Valid(d) {
		d = bytes.ToValidUTF8(d, []byte("\uFFFD"))
	}
	return string(d), nil
}

// Diff compares two open packages with the engine's version diff.
func (s *Session) Diff(oldID, newID string) (Change, error) {
	o, ok1 := s.pkgs[oldID]
	n, ok2 := s.pkgs[newID]
	if !ok1 || !ok2 {
		return Change{}, ErrNotOpen
	}
	c := Change{NewFindings: analyzer.Diff(o.rep, n.rep), Added: []string{}, Removed: []string{}, Modified: []string{}}
	if c.NewFindings == nil {
		c.NewFindings = []analyzer.Finding{}
	}
	for p, d := range n.files {
		if od, ok := o.files[p]; !ok {
			c.Added = append(c.Added, p)
		} else if !bytes.Equal(od, d) {
			c.Modified = append(c.Modified, p)
		}
	}
	for p := range o.files {
		if _, ok := n.files[p]; !ok {
			c.Removed = append(c.Removed, p)
		}
	}
	for _, l := range [][]string{c.Added, c.Removed, c.Modified} {
		sort.Strings(l)
	}
	return c, nil
}

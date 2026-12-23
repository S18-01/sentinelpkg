package live

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/S18-01/sentinelpkg/internal/analyzer"
	"github.com/S18-01/sentinelpkg/internal/archive"
)

func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	g := gzip.NewWriter(&buf)
	w := tar.NewWriter(g)
	for n, c := range files {
		if err := w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(c))
	}
	w.Close()
	g.Close()
	return buf.Bytes()
}

// The browser must never disagree with the command line.
func TestMatchesCommandLineOnEveryFixture(t *testing.T) {
	dirs, err := filepath.Glob("../../testdata/dataset/*-*")
	if err != nil || len(dirs) < 13 {
		t.Fatalf("fixtures not found: %v %v", dirs, err)
	}
	for _, dir := range dirs {
		want, err := analyzer.Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, _ error) error {
			if d.Type().IsRegular() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(dir, p)
				files["package/"+filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
		got, err := NewSession().OpenArchive("a", want.Package+".tgz", tgz(t, files))
		if err != nil {
			t.Fatal(err)
		}
		got.Report.Package = want.Package
		w, _ := json.Marshal(want)
		if want.Findings == nil {
			want.Findings = []analyzer.Finding{}
			w, _ = json.Marshal(want)
		}
		if g, _ := json.Marshal(got.Report); !bytes.Equal(g, w) {
			t.Errorf("%s:\n got %s\nwant %s", want.Package, g, w)
		}
	}
}

func TestSkipsVendoredDirectories(t *testing.T) {
	o := NewSession().OpenText("a", map[string]string{"node_modules/x/i.js": `eval(atob("MQ=="))`, "node_modules.js": "1"})
	if o.Report.Files != 1 || o.Report.Score != 0 {
		t.Fatalf("got %+v", o.Report)
	}
}

func TestHostileArchives(t *testing.T) {
	s := NewSession()
	if _, err := s.OpenArchive("a", "x.tgz", tgz(t, map[string]string{"../../etc/x": "1"})); !errors.Is(err, archive.ErrTraversal) {
		t.Fatalf("traversal: %v", err)
	}
	old := Limits
	defer func() { Limits = old }()
	Limits = archive.Limits{MaxTotalBytes: 1000, MaxFileBytes: 1000, MaxEntries: 3}
	if _, err := s.OpenArchive("a", "x.tgz", tgz(t, map[string]string{"a": string(make([]byte, 5000))})); !errors.Is(err, archive.ErrTooLarge) {
		t.Fatalf("size: %v", err)
	}
	if _, err := s.OpenArchive("a", "x.tgz", tgz(t, map[string]string{"a": "", "b": "", "c": "", "d": ""})); !errors.Is(err, archive.ErrTooLarge) {
		t.Fatalf("entries: %v", err)
	}
	if _, err := s.OpenArchive("a", "x.exe", nil); !errors.Is(err, archive.ErrUnsupported) {
		t.Fatalf("type: %v", err)
	}
	if _, err := s.OpenArchive("a", "x.whl", []byte("not a zip")); !errors.Is(err, zip.ErrFormat) {
		t.Fatalf("zip: %v", err)
	}
}

func TestDiffAndRead(t *testing.T) {
	s := NewSession()
	s.OpenText("old", map[string]string{"a.js": "1", "b.js": "2", "gone.js": ""})
	s.OpenText("new", map[string]string{"a.js": "1", "b.js": `eval(atob("MQ=="))`, "c.js": ""})
	c, err := s.Diff("old", "new")
	if err != nil || len(c.NewFindings) != 1 || c.NewFindings[0].Rule != "SP-DYNAMIC-EXEC" ||
		len(c.Added) != 1 || len(c.Removed) != 1 || len(c.Modified) != 1 || c.Modified[0] != "b.js" {
		t.Fatalf("got %+v %v", c, err)
	}
	if txt, err := s.Read("new", "a.js"); txt != "1" || err != nil {
		t.Fatal(txt, err)
	}
	if _, err := s.Diff("old", "missing"); !errors.Is(err, ErrNotOpen) {
		t.Fatal(err)
	}
	for _, id := range []string{"1", "2", "3", "4"} {
		s.OpenText(id, nil)
	}
	if _, err := s.Read("old", "a.js"); !errors.Is(err, ErrNotOpen) {
		t.Fatal("old packages must be dropped")
	}
}

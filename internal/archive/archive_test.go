package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body string
	typ        byte
	link       string
}

func writeTgz(t *testing.T, ents []entry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body)), Typeflag: typ, Linkname: e.link}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	p := filepath.Join(t.TempDir(), "pkg.tgz")
	os.WriteFile(p, buf.Bytes(), 0o644)
	return p
}

func writeZip(t *testing.T, ents map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, b := range ents {
		w, _ := zw.Create(n)
		w.Write([]byte(b))
	}
	zw.Close()
	p := filepath.Join(t.TempDir(), "pkg-1.0-py3-none-any.whl")
	os.WriteFile(p, buf.Bytes(), 0o644)
	return p
}

func TestExtractNPMTarballDescendsIntoPackageRoot(t *testing.T) {
	p := writeTgz(t, []entry{{name: "package/package.json", body: `{"name":"x"}`}, {name: "package/index.js", body: "1"}})
	dir, err := Extract(p, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer Cleanup(dir)
	if filepath.Base(dir) != "package" {
		t.Fatalf("expected package root, got %s", dir)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "index.js")); string(b) != "1" {
		t.Fatal("content not extracted")
	}
	// extracted files are never executable, even when the archive says 0755
	if st, _ := os.Stat(filepath.Join(dir, "index.js")); st.Mode().Perm()&0o111 != 0 {
		t.Fatalf("extracted file is executable: %v", st.Mode())
	}
}

func TestRejectsPathTraversal(t *testing.T) {
	for _, name := range []string{"../evil.sh", "package/../../evil.sh", "/etc/cron.d/x", "C:/Windows/x", "..\\evil.bat"} {
		p := writeTgz(t, []entry{{name: name, body: "x"}})
		if _, err := Extract(p, DefaultLimits); !errors.Is(err, ErrTraversal) {
			t.Errorf("%q: want ErrTraversal, got %v", name, err)
		}
	}
	z := writeZip(t, map[string]string{"../../x.py": "x"})
	if _, err := Extract(z, DefaultLimits); !errors.Is(err, ErrTraversal) {
		t.Errorf("zip slip not rejected: %v", err)
	}
}

func TestSkipsSymlinksAndHardlinks(t *testing.T) {
	p := writeTgz(t, []entry{
		{name: "package/index.js", body: "ok"},
		{name: "package/creds", typ: tar.TypeSymlink, link: "/home/user/.aws/credentials"},
		{name: "package/hl", typ: tar.TypeLink, link: "/etc/passwd"},
	})
	dir, err := Extract(p, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer Cleanup(dir)
	for _, n := range []string{"creds", "hl"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s should not exist, got %v", n, err)
		}
	}
}

func TestBombLimits(t *testing.T) {
	big := strings.Repeat("A", 4096)
	p := writeTgz(t, []entry{{name: "a", body: big}, {name: "b", body: big}})
	if _, err := Extract(p, Limits{MaxTotalBytes: 6000, MaxFileBytes: 5000, MaxEntries: 10}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("total cap: got %v", err)
	}
	if _, err := Extract(p, Limits{MaxTotalBytes: 1 << 20, MaxFileBytes: 1000, MaxEntries: 10}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("file cap: got %v", err)
	}
	if _, err := Extract(p, Limits{MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxEntries: 1}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("entry cap: got %v", err)
	}
}

func TestWheelExtracts(t *testing.T) {
	z := writeZip(t, map[string]string{"pkg/__init__.py": "x = 1\n", "pkg-1.0.dist-info/METADATA": "Name: pkg\n"})
	dir, err := Extract(z, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer Cleanup(dir)
	if _, err := os.Stat(filepath.Join(dir, "pkg", "__init__.py")); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupOnlyDeletesOwnTempDirs(t *testing.T) {
	keep := filepath.Join(t.TempDir(), "sentinelpkg-not-temp-root", "x")
	os.MkdirAll(keep, 0o755)
	Cleanup(keep) // parent is named sentinelpkg-* but is not a direct child of os.TempDir
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("Cleanup deleted a directory it does not own")
	}
}

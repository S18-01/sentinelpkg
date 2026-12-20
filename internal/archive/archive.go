// Package archive extracts npm and PyPI distribution files (.tgz, .tar.gz,
// .whl, .zip) into a temporary directory for static analysis.
//
// The archives are hostile input, so extraction is defensive:
//   - entries that would escape the destination (zip-slip, absolute paths) are rejected
//   - symlinks, hard links, devices and FIFOs are skipped, never created
//   - total uncompressed size, per-file size and entry count are capped (zip/tar bombs)
//
// Nothing is executed. The caller must remove the returned directory.
package archive

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits bound what one archive may expand to.
type Limits struct {
	MaxTotalBytes int64
	MaxFileBytes  int64
	MaxEntries    int
}

// DefaultLimits fit real packages: the largest popular sdists/wheels are well under these.
var DefaultLimits = Limits{MaxTotalBytes: 512 << 20, MaxFileBytes: 128 << 20, MaxEntries: 20000}

var (
	ErrUnsupported = errors.New("unsupported archive type")
	ErrTraversal   = errors.New("archive entry escapes destination")
	ErrTooLarge    = errors.New("archive exceeds size or entry limits")
)

// Supported reports whether name looks like a distribution archive.
func Supported(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{".tgz", ".tar.gz", ".whl", ".zip", ".tar"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// Extract unpacks src into a new temporary directory and returns its path.
// When an npm tarball has the conventional single "package/" root, or an
// sdist has a single "<name>-<version>/" root, the returned path points inside it.
func Extract(src string, lim Limits) (string, error) {
	dst, err := os.MkdirTemp("", "sentinelpkg-*")
	if err != nil {
		return "", err
	}
	n := strings.ToLower(src)
	switch {
	case strings.HasSuffix(n, ".whl"), strings.HasSuffix(n, ".zip"):
		err = extractZip(src, dst, lim)
	case strings.HasSuffix(n, ".tgz"), strings.HasSuffix(n, ".tar.gz"):
		err = extractTar(src, dst, lim, true)
	case strings.HasSuffix(n, ".tar"):
		err = extractTar(src, dst, lim, false)
	default:
		err = ErrUnsupported
	}
	if err != nil {
		os.RemoveAll(dst)
		return "", fmt.Errorf("%s: %w", filepath.Base(src), err)
	}
	return singleRoot(dst), nil
}

// Cleanup removes a directory returned by Extract (which may be one level below the temp root).
// It only ever deletes a direct child of the system temp directory named sentinelpkg-*.
func Cleanup(dir string) {
	tmp := filepath.Clean(os.TempDir())
	for d := filepath.Clean(dir); d != "" && d != filepath.Dir(d); d = filepath.Dir(d) {
		if filepath.Dir(d) == tmp {
			if strings.HasPrefix(filepath.Base(d), "sentinelpkg-") {
				os.RemoveAll(d)
			}
			return
		}
	}
}

// safeJoin maps an archive entry name to a path inside dst, or fails.
func safeJoin(dst, name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	if name == "" || strings.HasPrefix(name, "/") || (len(name) > 1 && name[1] == ':') {
		return "", ErrTraversal
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", ErrTraversal
	}
	p := filepath.Join(dst, filepath.FromSlash(clean))
	rel, err := filepath.Rel(dst, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrTraversal
	}
	return p, nil
}

type budget struct {
	lim     Limits
	total   int64
	entries int
}

func (b *budget) entry() error {
	b.entries++
	if b.entries > b.lim.MaxEntries {
		return ErrTooLarge
	}
	return nil
}

// write copies at most MaxFileBytes and the remaining total budget; exceeding either fails.
func (b *budget) write(p string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644) // never executable
	if err != nil {
		return err
	}
	defer f.Close()
	allow := b.lim.MaxFileBytes
	if rem := b.lim.MaxTotalBytes - b.total; rem < allow {
		allow = rem
	}
	n, err := io.Copy(f, io.LimitReader(r, allow+1))
	b.total += n
	if err != nil {
		return err
	}
	if n > allow {
		return ErrTooLarge
	}
	return nil
}

func extractZip(src, dst string, lim Limits) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer zr.Close()
	b := &budget{lim: lim}
	for _, f := range zr.File {
		if err := b.entry(); err != nil {
			return err
		}
		p, err := safeJoin(dst, f.Name)
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode.IsDir() {
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			continue
		}
		if !mode.IsRegular() { // symlinks and specials are skipped
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = b.write(p, rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func extractTar(src, dst string, lim Limits, gz bool) error {
	fh, err := os.Open(src)
	if err != nil {
		return err
	}
	defer fh.Close()
	var r io.Reader = fh
	if gz {
		g, err := gzip.NewReader(fh)
		if err != nil {
			return err
		}
		defer g.Close()
		r = g
	}
	tr := tar.NewReader(r)
	b := &budget{lim: lim}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := b.entry(); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader || h.Typeflag == tar.TypeXHeader {
			continue
		}
		p, err := safeJoin(dst, h.Name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := b.write(p, tr); err != nil {
				return err
			}
		default: // symlinks, hard links, devices, FIFOs: skipped
		}
	}
}

// singleRoot descends into a lone top-level directory (npm "package/", sdist "name-1.0/").
func singleRoot(dst string) string {
	ents, err := os.ReadDir(dst)
	if err != nil || len(ents) != 1 || !ents[0].IsDir() {
		return dst
	}
	return filepath.Join(dst, ents[0].Name())
}

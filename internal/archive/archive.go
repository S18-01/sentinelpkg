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
	"bytes"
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
	err = extractFile(src, diskDest(dst), lim)
	if err != nil {
		os.RemoveAll(dst)
		return "", fmt.Errorf("%s: %w", filepath.Base(src), err)
	}
	return singleRoot(dst), nil
}

func extractFile(src string, dst dest, lim Limits) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return unpack(src, f, info.Size(), dst, lim)
}

// ExtractMemory unpacks an archive already held in memory, under the same
// rules and limits as Extract, and returns its files keyed by slash-separated
// path. A lone top-level directory is stripped.
func ExtractMemory(name string, data []byte, lim Limits) (map[string][]byte, error) {
	m := memDest{}
	if err := unpack(name, bytes.NewReader(data), int64(len(data)), m, lim); err != nil {
		return nil, fmt.Errorf("%s: %w", path.Base(name), err)
	}
	return stripRoot(m), nil
}

type source interface {
	io.Reader
	io.ReaderAt
}

func unpack(name string, src source, size int64, dst dest, lim Limits) error {
	b := &budget{lim: lim}
	switch n := strings.ToLower(name); {
	case strings.HasSuffix(n, ".whl"), strings.HasSuffix(n, ".zip"):
		return unpackZip(src, size, dst, b)
	case strings.HasSuffix(n, ".tgz"), strings.HasSuffix(n, ".tar.gz"):
		g, err := gzip.NewReader(src)
		if err != nil {
			return err
		}
		defer g.Close()
		return unpackTar(g, dst, b)
	case strings.HasSuffix(n, ".tar"):
		return unpackTar(src, dst, b)
	}
	return ErrUnsupported
}

// dest receives entries whose names have already been checked by safeName.
type dest interface {
	dir(name string) error
	create(name string) (io.WriteCloser, error)
}

type diskDest string

func (d diskDest) path(name string) string { return filepath.Join(string(d), filepath.FromSlash(name)) }

func (d diskDest) dir(name string) error { return os.MkdirAll(d.path(name), 0o755) }

func (d diskDest) create(name string) (io.WriteCloser, error) {
	p := d.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644) // never executable
}

type memDest map[string][]byte

func (m memDest) dir(string) error { return nil }

func (m memDest) create(name string) (io.WriteCloser, error) { return &memFile{m: m, name: name}, nil }

type memFile struct {
	bytes.Buffer
	m    memDest
	name string
}

func (f *memFile) Close() error {
	f.m[f.name] = f.Bytes()
	return nil
}

// stripRoot is singleRoot for in-memory packages.
func stripRoot(m map[string][]byte) map[string][]byte {
	root := ""
	for name := range m {
		i := strings.IndexByte(name, '/')
		if i < 0 || (root != "" && name[:i+1] != root) {
			return m
		}
		root = name[:i+1]
	}
	out := make(map[string][]byte, len(m))
	for name, data := range m {
		out[strings.TrimPrefix(name, root)] = data
	}
	return out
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

// safeName cleans an archive entry name, or fails if it would leave the destination.
func safeName(name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	if name == "" || strings.HasPrefix(name, "/") || (len(name) > 1 && name[1] == ':') {
		return "", ErrTraversal
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", ErrTraversal
	}
	return clean, nil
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
func (b *budget) write(dst dest, name string, r io.Reader) error {
	f, err := dst.create(name)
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

func unpackZip(src io.ReaderAt, size int64, dst dest, b *budget) error {
	zr, err := zip.NewReader(src, size)
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		if err := b.entry(); err != nil {
			return err
		}
		name, err := safeName(f.Name)
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode.IsDir() {
			if err := dst.dir(name); err != nil {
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
		err = b.write(dst, name, rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func unpackTar(r io.Reader, dst dest, b *budget) error {
	tr := tar.NewReader(r)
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
		name, err := safeName(h.Name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := dst.dir(name); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := b.write(dst, name, tr); err != nil {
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

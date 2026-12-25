// Package registry fetches package artifacts from PyPI and npm for scanning:
// the newest uploads (to catch malware within minutes of publication) and the
// most-downloaded packages (to measure false positives at real-world scale).
//
// Every download is verified against the digest the registry publishes
// (PyPI sha256, npm sha512 integrity) and size-capped. Nothing is installed or run.
package registry

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Artifact is one downloadable distribution file.
type Artifact struct {
	Ecosystem string `json:"ecosystem"` // pypi | npm
	Name      string `json:"name"`
	Version   string `json:"version"`
	Filename  string `json:"filename"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256,omitempty"`    // PyPI
	Integrity string `json:"integrity,omitempty"` // npm, "sha512-<base64>"
}

// Client talks to the registries. Base URLs are overridable for tests and mirrors.
type Client struct {
	HTTP        *http.Client
	PyPIBase    string // https://pypi.org
	NPMBase     string // https://registry.npmjs.org
	NPMFeed     string // https://replicate.npmjs.com, npm's public change feed
	MaxDownload int64
	UserAgent   string
}

func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 60 * time.Second}, PyPIBase: "https://pypi.org",
		NPMBase: "https://registry.npmjs.org", NPMFeed: "https://replicate.npmjs.com", MaxDownload: 200 << 20,
		UserAgent: "sentinelpkg (+https://github.com/S18-01/sentinelpkg)"}
}

var ErrDigest = errors.New("downloaded file does not match the registry digest")

func (c *Client) get(ctx context.Context, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return resp, nil
}

func (c *Client) getJSON(ctx context.Context, u string, v any) error {
	resp, err := c.get(ctx, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(v)
}

// Release is a (name, version) pair from a feed.
type Release struct{ Name, Version string }

// PyPIRecent reads PyPI's "newest releases" RSS feed.
func (c *Client) PyPIRecent(ctx context.Context) ([]Release, error) {
	resp, err := c.get(ctx, c.PyPIBase+"/rss/updates.xml")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var feed struct {
		Items []struct {
			Title string `xml:"title"`
			Link  string `xml:"link"`
		} `xml:"channel>item"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&feed); err != nil {
		return nil, err
	}
	var out []Release
	for _, it := range feed.Items {
		if f := strings.Fields(it.Title); len(f) == 2 {
			out = append(out, Release{f[0], f[1]})
		}
	}
	return out, nil
}

var projectLink = regexp.MustCompile(`/project/([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)/?$`)

// PyPINew reads PyPI's "newest packages" feed: projects that did not exist before.
// The version is left empty, which means the latest one.
func (c *Client) PyPINew(ctx context.Context) ([]Release, error) {
	resp, err := c.get(ctx, c.PyPIBase+"/rss/packages.xml")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var feed struct {
		Items []struct {
			Link string `xml:"link"`
		} `xml:"channel>item"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&feed); err != nil {
		return nil, err
	}
	var out []Release
	for _, it := range feed.Items {
		if m := projectLink.FindStringSubmatch(strings.TrimSpace(it.Link)); m != nil {
			out = append(out, Release{m[1], ""})
		}
	}
	return out, nil
}

// NPMRecent returns up to n packages that changed most recently, newest first, from
// npm's public change feed. The version is left empty, which means the latest one.
func (c *Client) NPMRecent(ctx context.Context, n int) ([]Release, error) {
	var head struct {
		UpdateSeq int64 `json:"update_seq"`
	}
	if err := c.getJSON(ctx, c.NPMFeed+"/", &head); err != nil {
		return nil, err
	}
	if head.UpdateSeq <= 0 {
		return nil, errors.New("npm feed: no sequence number")
	}
	window := int64(n * 6) // some changes repeat a package or remove one
	var page struct {
		Results []struct {
			ID      string `json:"id"`
			Deleted bool   `json:"deleted"`
		} `json:"results"`
	}
	u := fmt.Sprintf("%s/registry/_changes?since=%d&limit=%d", c.NPMFeed, max(0, head.UpdateSeq-window), window)
	if err := c.getJSON(ctx, u, &page); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Release
	for i := len(page.Results) - 1; i >= 0 && len(out) < n; i-- {
		if r := page.Results[i]; !r.Deleted && r.ID != "" && !seen[r.ID] {
			seen[r.ID] = true
			out = append(out, Release{r.ID, ""})
		}
	}
	return out, nil
}

// PyPIArtifact picks the sdist (source is what install hooks run) or else the first wheel.
func (c *Client) PyPIArtifact(ctx context.Context, name, version string) (Artifact, error) {
	u := c.PyPIBase + "/pypi/" + url.PathEscape(name) + "/"
	if version != "" {
		u += url.PathEscape(version) + "/"
	}
	var meta struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		URLs []struct {
			Filename    string            `json:"filename"`
			URL         string            `json:"url"`
			PackageType string            `json:"packagetype"`
			Digests     map[string]string `json:"digests"`
		} `json:"urls"`
	}
	if err := c.getJSON(ctx, u+"json", &meta); err != nil {
		return Artifact{}, err
	}
	pick := -1
	for i, f := range meta.URLs {
		if f.PackageType == "sdist" {
			pick = i
			break
		}
		if pick < 0 && f.PackageType == "bdist_wheel" {
			pick = i
		}
	}
	if pick < 0 {
		return Artifact{}, fmt.Errorf("pypi %s %s: no sdist or wheel", name, version)
	}
	f := meta.URLs[pick]
	return Artifact{Ecosystem: "pypi", Name: name, Version: meta.Info.Version, Filename: f.Filename, URL: f.URL, SHA256: f.Digests["sha256"]}, nil
}

// NPMArtifact resolves a version (or "latest") to its tarball.
func (c *Client) NPMArtifact(ctx context.Context, name, version string) (Artifact, error) {
	if version == "" {
		version = "latest"
	}
	// Scoped names keep their "@" but escape the "/".
	esc := strings.Replace(url.PathEscape(name), "%40", "@", 1)
	var meta struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Dist    struct {
			Tarball   string `json:"tarball"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	}
	if err := c.getJSON(ctx, c.NPMBase+"/"+esc+"/"+url.PathEscape(version), &meta); err != nil {
		return Artifact{}, err
	}
	if meta.Dist.Tarball == "" {
		return Artifact{}, fmt.Errorf("npm %s@%s: no tarball", name, version)
	}
	return Artifact{Ecosystem: "npm", Name: name, Version: meta.Version, Filename: path.Base(meta.Dist.Tarball),
		URL: meta.Dist.Tarball, Integrity: meta.Dist.Integrity}, nil
}

// allowedHost keeps downloads on the registries' own hosts: metadata is
// attacker-influenced, so a tarball URL pointing elsewhere is refused.
func (c *Client) allowedHost(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	ok := map[string]bool{"files.pythonhosted.org": true}
	for _, b := range []string{c.PyPIBase, c.NPMBase} {
		if bu, err := url.Parse(b); err == nil {
			ok[bu.Host] = true
		}
	}
	if u.Scheme == "http" && !strings.HasPrefix(u.Host, "127.0.0.1") {
		return false
	}
	return ok[u.Host]
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// LocalName is the on-disk file name: ecosystem, package and version, never attacker-chosen paths.
func (a Artifact) LocalName() string {
	ext := ".tgz"
	switch fn := strings.ToLower(a.Filename); {
	case strings.HasSuffix(fn, ".tar.gz"):
		ext = ".tar.gz"
	case strings.HasSuffix(fn, ".whl"):
		ext = ".whl"
	case strings.HasSuffix(fn, ".zip"):
		ext = ".zip"
	}
	return a.Ecosystem + "__" + unsafeChars.ReplaceAllString(a.Name, "_") + "__" + unsafeChars.ReplaceAllString(a.Version, "_") + ext
}

// Download writes the artifact into dir and verifies its digest. A mismatch deletes the file.
func (c *Client) Download(ctx context.Context, a Artifact, dir string) (string, error) {
	var h hash.Hash
	var want string
	switch {
	case a.SHA256 != "":
		h, want = sha256.New(), strings.ToLower(a.SHA256)
	case strings.HasPrefix(a.Integrity, "sha512-"):
		h = sha512.New()
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(a.Integrity, "sha512-"))
		if err != nil {
			return "", fmt.Errorf("bad integrity for %s: %w", a.Name, err)
		}
		want = hex.EncodeToString(raw)
	default:
		return "", fmt.Errorf("%s %s: registry published no usable digest; refusing", a.Name, a.Version)
	}
	if !c.allowedHost(a.URL) {
		return "", fmt.Errorf("%s: download host not allowed: %s", a.Name, a.URL)
	}
	resp, err := c.get(ctx, a.URL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	p := filepath.Join(dir, a.LocalName())
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, c.MaxDownload+1))
	f.Close()
	if err == nil && n > c.MaxDownload {
		err = fmt.Errorf("%s exceeds %d bytes", a.Filename, c.MaxDownload)
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != want {
		err = ErrDigest
	}
	if err != nil {
		os.Remove(p)
		return "", err
	}
	return p, nil
}

// TopPyPI returns the n most-downloaded project names from a hugovk/top-pypi-packages style list.
func (c *Client) TopPyPI(ctx context.Context, listURL string, n int) ([]string, error) {
	var data struct {
		Rows []struct {
			Project string `json:"project"`
		} `json:"rows"`
	}
	if err := c.getJSON(ctx, listURL, &data); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range data.Rows {
		if len(out) == n {
			break
		}
		out = append(out, r.Project)
	}
	return out, nil
}

// TopNPM uses the registry search API ranked by popularity (250 per page).
func (c *Client) TopNPM(ctx context.Context, n int) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for from := 0; len(out) < n && from < 5000; from += 250 {
		var res struct {
			Objects []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"objects"`
		}
		u := fmt.Sprintf("%s/-/v1/search?text=not:insecure&popularity=1.0&quality=0.0&maintenance=0.0&size=250&from=%d", c.NPMBase, from)
		if err := c.getJSON(ctx, u, &res); err != nil {
			return out, err
		}
		if len(res.Objects) == 0 {
			break
		}
		for _, o := range res.Objects {
			if name := o.Package.Name; !seen[name] && len(out) < n {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out, nil
}

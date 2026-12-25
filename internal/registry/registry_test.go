package registry

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fake(t *testing.T, body []byte) (*httptest.Server, *Client) {
	t.Helper()
	sum := sha256.Sum256(body)
	s512 := sha512.Sum512(body)
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/rss/updates.xml", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<?xml version="1.0"?><rss><channel>
<item><title>colorz 1.0.3</title><link>x</link></item>
<item><title>weird title with spaces</title></item>
<item><title>reqeusts 2.31.0</title></item></channel></rss>`)
	})
	mux.HandleFunc("/pypi/colorz/1.0.3/json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"info":{"version":"1.0.3"},"urls":[
 {"filename":"colorz-1.0.3-py3-none-any.whl","url":"%[1]s/f/w.whl","packagetype":"bdist_wheel","digests":{"sha256":"00"}},
 {"filename":"colorz-1.0.3.tar.gz","url":"%[1]s/f/colorz-1.0.3.tar.gz","packagetype":"sdist","digests":{"sha256":"%[2]s"}}]}`, srv.URL, hex.EncodeToString(sum[:]))
	})
	mux.HandleFunc("/pypi/evilhost/json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"info":{"version":"1"},"urls":[{"filename":"x.tar.gz","url":"https://attacker.example/x.tar.gz","packagetype":"sdist","digests":{"sha256":"aa"}}]}`)
	})
	mux.HandleFunc("/@scope%2fpkg/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"name":"@scope/pkg","version":"2.0.0","dist":{"tarball":"%s/f/pkg-2.0.0.tgz","integrity":"sha512-%s"}}`, srv.URL, base64.StdEncoding.EncodeToString(s512[:]))
	})
	mux.HandleFunc("/f/", func(w http.ResponseWriter, r *http.Request) { w.Write(body) })
	mux.HandleFunc("/top.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rows":[{"project":"boto3"},{"project":"urllib3"},{"project":"requests"}]}`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New()
	c.PyPIBase, c.NPMBase = srv.URL, srv.URL
	return srv, c
}

func TestPyPIFeedArtifactAndVerifiedDownload(t *testing.T) {
	body := []byte("sdist bytes")
	_, c := fake(t, body)
	ctx := context.Background()
	rels, err := c.PyPIRecent(ctx)
	if err != nil || len(rels) != 2 || rels[0] != (Release{"colorz", "1.0.3"}) {
		t.Fatalf("feed: %v %v", rels, err)
	}
	a, err := c.PyPIArtifact(ctx, "colorz", "1.0.3")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(a.Filename, ".tar.gz") {
		t.Fatalf("should prefer sdist, got %s", a.Filename)
	}
	p, err := c.Download(ctx, a, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(p) != "pypi__colorz__1.0.3.tar.gz" {
		t.Fatalf("local name: %s", p)
	}
}

func TestDigestMismatchDeletesFile(t *testing.T) {
	srv, c := fake(t, []byte("real"))
	dir := t.TempDir()
	a := Artifact{Ecosystem: "pypi", Name: "x", Version: "1", Filename: "x.tar.gz", URL: srv.URL + "/f/x", SHA256: strings.Repeat("0", 64)}
	if _, err := c.Download(context.Background(), a, dir); !errors.Is(err, ErrDigest) {
		t.Fatalf("want ErrDigest, got %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("tampered file left on disk")
	}
}

func TestRefusesForeignHostAndMissingDigest(t *testing.T) {
	srv, c := fake(t, []byte("x"))
	ctx := context.Background()
	a, err := c.PyPIArtifact(ctx, "evilhost", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Download(ctx, a, t.TempDir()); err == nil || !strings.Contains(err.Error(), "host not allowed") {
		t.Fatalf("foreign host should be refused: %v", err)
	}
	nod := Artifact{Name: "n", URL: srv.URL + "/f/x", Filename: "x.tgz"}
	if _, err := c.Download(ctx, nod, t.TempDir()); err == nil {
		t.Fatal("download without a published digest should be refused")
	}
}

func TestNPMScopedIntegrity(t *testing.T) {
	_, c := fake(t, []byte("npm tarball"))
	ctx := context.Background()
	a, err := c.NPMArtifact(ctx, "@scope/pkg", "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Download(ctx, a, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(p) != "npm___scope_pkg__2.0.0.tgz" {
		t.Fatalf("unsafe characters must be stripped from local names: %s", p)
	}
}

func TestTopPyPI(t *testing.T) {
	srv, c := fake(t, nil)
	got, err := c.TopPyPI(context.Background(), srv.URL+"/top.json", 2)
	if err != nil || len(got) != 2 || got[0] != "boto3" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestNewestPackageFeeds(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rss/packages.xml", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<rss><channel><item><link>https://pypi.org/project/new-lib/</link></item><item><link>https://pypi.org/project/../../evil</link></item></channel></rss>`)
	})
	mux.HandleFunc("/registry/_changes", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("since") != "982" {
			t.Errorf("since: %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, `{"results":[{"id":"old"},{"id":"gone","deleted":true},{"id":"@scope/a"},{"id":"b"},{"id":"@scope/a"}]}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"update_seq":1000}`) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New()
	c.PyPIBase, c.NPMFeed = srv.URL, srv.URL
	if got, err := c.PyPINew(context.Background()); err != nil || fmt.Sprint(got) != "[{new-lib }]" {
		t.Fatalf("pypi: %v %v", got, err)
	}
	if got, err := c.NPMRecent(context.Background(), 3); err != nil || fmt.Sprint(got) != "[{@scope/a } {b } {old }]" {
		t.Fatalf("npm: %v %v", got, err)
	}
}

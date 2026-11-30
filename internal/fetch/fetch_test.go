package fetch

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

func TestResolver(t *testing.T) {
	body := []byte("package bytes")
	sha := sig.SHA256Hex(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.zip":
			w.Write(body)
		case "/evil.zip":
			w.Write([]byte("other bytes"))
		case "/to-http":
			http.Redirect(w, r, "http://example.com/good.zip", http.StatusFound)
		case "/to-good":
			http.Redirect(w, r, "/good.zip", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	r := &Resolver{Dir: dir, AllowLoopbackHTTP: true}
	if _, _, err := r.Get(sha, int64(len(body)), srv.URL+"/evil.zip"); err == nil || !strings.Contains(err.Error(), "sha256 is") {
		t.Fatalf("tampered bytes: %v", err)
	}
	if _, _, err := r.Get(sha, 3, srv.URL+"/good.zip"); err == nil {
		t.Fatal("wrong size accepted")
	}
	b, from, err := r.Get(sha, int64(len(body)), srv.URL+"/good.zip")
	if err != nil || string(b) != string(body) || !strings.HasSuffix(from, "/good.zip") {
		t.Fatalf("good: %v %q", err, from)
	}
	if cached, _ := os.ReadFile(filepath.Join(dir, sha+".zip")); string(cached) != string(body) {
		t.Fatal("not cached")
	}
	off := &Resolver{Dir: dir, Offline: true}
	if _, from, err := off.Get(sha, int64(len(body)), ""); err != nil || !strings.HasSuffix(from, sha+".zip") {
		t.Fatalf("offline from cache: %v", err)
	}
	strict := &Resolver{}
	if _, _, err := strict.Get(sha, 0, srv.URL+"/good.zip"); err == nil || !strings.Contains(err.Error(), "only https") {
		t.Fatalf("plain http fetched: %v", err)
	}
	if _, _, err := (&Resolver{Offline: true}).Get(sha, 0, srv.URL+"/good.zip"); err == nil {
		t.Fatal("offline fetched")
	}
	// a redirect is held to the same rule as the address it started from
	fresh := &Resolver{AllowLoopbackHTTP: true}
	if _, _, err := fresh.Get(sha, 0, srv.URL+"/to-good"); err != nil {
		t.Fatalf("a redirect within the rules: %v", err)
	}
	if _, _, err := fresh.Get(sha, 0, srv.URL+"/to-http"); err == nil || !strings.Contains(err.Error(), "redirected to http://example.com") {
		t.Fatalf("redirect to plain http followed: %v", err)
	}
}

func TestOnlyPublicAddresses(t *testing.T) {
	r := &Resolver{}
	for _, a := range []string{"127.0.0.1:443", "[::1]:443", "10.1.2.3:443", "192.168.1.10:443", "172.16.0.1:443",
		"169.254.169.254:443", "100.101.102.103:443", "0.0.0.0:443", "[fd00::1]:443", "[fe80::1]:443", "[::ffff:10.0.0.1]:443"} {
		if err := r.publicAddress("tcp", a, nil); err == nil {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"140.82.112.3:443", "[2606:50c0:8000::153]:443"} {
		if err := r.publicAddress("tcp", a, nil); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	if err := (&Resolver{AllowLoopbackHTTP: true}).publicAddress("tcp", "127.0.0.1:80", nil); err != nil {
		t.Errorf("tests' loopback: %v", err)
	}
	// one client per resolver, holding no connection open between downloads
	if c := r.client(); c != r.client() || !c.Transport.(*http.Transport).DisableKeepAlives {
		t.Error("a new client per download, or one that keeps connections open")
	}
}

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
}

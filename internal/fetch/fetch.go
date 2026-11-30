// Package fetch finds a release's package bytes: in a local folder of
// packages named by sha256, or at the release's source.url. Bytes are
// checked by sha256 and size, never trusted by address.
package fetch

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// MaxBytes bounds a download.
const MaxBytes = 128 << 20

// Resolver finds packages.
type Resolver struct {
	Dir     string // folder of <sha256>.zip files; fetched packages are saved here when set
	Offline bool   // never use the network
	SiteURL string // also try <SiteURL>/packages/<sha256>.zip
	// AllowLoopbackHTTP lets tests serve packages from http://127.0.0.1.
	AllowLoopbackHTTP bool
	Client            *http.Client
}

// Get returns a package's bytes and where they came from.
func (r *Resolver) Get(sha string, size int64, sourceURL string) ([]byte, string, error) {
	if !sig.IsSHA256Hex(sha) {
		return nil, "", fmt.Errorf("%q isn't a sha256", sha)
	}
	if r.Dir != "" {
		p := filepath.Join(r.Dir, sha+".zip")
		if b, err := os.ReadFile(p); err == nil {
			if err := check(b, sha, size); err != nil {
				return nil, "", fmt.Errorf("%s: %v", p, err)
			}
			return b, p, nil
		}
	}
	if r.Offline {
		return nil, "", fmt.Errorf("package %s isn't in %s and fetching is off", sha, orNone(r.Dir))
	}
	var tried []string
	for _, u := range []string{sourceURL, r.siteURL(sha)} {
		if u == "" {
			continue
		}
		b, err := r.download(u)
		if err == nil {
			err = check(b, sha, size)
		}
		if err != nil {
			tried = append(tried, fmt.Sprintf("%s: %v", u, err))
			continue
		}
		if r.Dir != "" {
			if err := save(r.Dir, sha, b); err != nil {
				return nil, "", err
			}
		}
		return b, u, nil
	}
	return nil, "", fmt.Errorf("couldn't get package %s (%v)", sha, tried)
}

func (r *Resolver) siteURL(sha string) string {
	if r.SiteURL == "" {
		return ""
	}
	return r.SiteURL + "/packages/" + sha + ".zip"
}

func orNone(s string) string {
	if s == "" {
		return "(no package folder)"
	}
	return s
}

func check(b []byte, sha string, size int64) error {
	if got := sig.SHA256Hex(b); got != sha {
		return fmt.Errorf("sha256 is %s, the release says %s", got, sha)
	}
	if size > 0 && int64(len(b)) != size {
		return fmt.Errorf("%d bytes, the release says %d", len(b), size)
	}
	return nil
}

func (r *Resolver) download(raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	loopback := u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")
	if u.Scheme != "https" && !(loopback && r.AllowLoopbackHTTP) {
		return nil, errors.New("only https addresses are fetched")
	}
	c := r.Client
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "hlreg (ember registry checker)")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxBytes)
	}
	return b, nil
}

func save(dir, sha string, b []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".part-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, sha+".zip"))
}

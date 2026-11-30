// Package fetch finds a release's package bytes: in a local folder of
// packages named by sha256, or at the release's source.url. Bytes are
// checked by sha256 and size, never trusted by address.
package fetch

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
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

	once sync.Once
	http *http.Client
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

// fetchable says whether an address may be fetched: https, or (in tests)
// plain http on this machine.
func (r *Resolver) fetchable(u *url.URL) error {
	loopback := u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")
	if u.Scheme != "https" && !(loopback && r.AllowLoopbackHTTP) {
		return errors.New("only https addresses are fetched")
	}
	return nil
}

// cgnat is 100.64.0.0/10, the shared address space (a tailnet's too).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicAddress refuses a connection to anything but a public address:
// a source.url (or where it redirects) must never reach the machine
// running the check, its network or a cloud's metadata service. It runs
// on the address actually dialled, after DNS, so a name that resolves
// to a private address is refused too.
func (r *Resolver) publicAddress(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%s isn't an address", host)
	}
	ip = ip.Unmap()
	switch {
	case ip.IsLoopback() && r.AllowLoopbackHTTP:
		return nil
	case ip.IsLoopback(), ip.IsPrivate(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
		ip.IsInterfaceLocalMulticast(), ip.IsMulticast(), ip.IsUnspecified(), cgnat.Contains(ip):
		return fmt.Errorf("%s isn't a public address; packages are fetched only from the internet", ip)
	}
	return nil
}

// client is the resolver's one HTTP client (made on first use). Each
// package is fetched once from wherever its release says, so connections
// aren't kept open between downloads.
func (r *Resolver) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	r.once.Do(func() { r.http = r.newClient() })
	return r.http
}

func (r *Resolver) newClient() *http.Client {
	dialer := &net.Dialer{Timeout: 30 * time.Second, Control: r.publicAddress}
	return &http.Client{
		Timeout: 5 * time.Minute,
		Transport: &http.Transport{
			Proxy:               nil, // straight to the address checked above
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 30 * time.Second,
			ForceAttemptHTTP2:   true,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("more than 5 redirects")
			}
			if err := r.fetchable(req.URL); err != nil {
				return fmt.Errorf("redirected to %s: %v", req.URL.Redacted(), err)
			}
			return nil
		},
	}
}

func (r *Resolver) download(raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err := r.fetchable(u); err != nil {
		return nil, err
	}
	c := r.client()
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

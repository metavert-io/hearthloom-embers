package site

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// SnapshotFiles hashes every read-API file of a built site, keyed by the
// path a client asks for (relative to the API base): `embers/<name>` for
// the file served at embers/<name>/index.html. snapshot.json itself is
// left out.
func SnapshotFiles(siteDir string) (map[string]string, error) {
	root := filepath.Join(siteDir, filepath.FromSlash(API))
	files := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "snapshot.json" {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s isn't a plain file", rel)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		key := rel
		if dir, ok := strings.CutSuffix(rel, "/index.html"); ok {
			key = dir
		}
		if _, dup := files[key]; dup {
			return fmt.Errorf("two files are served at %s", key)
		}
		files[key] = sig.SHA256Hex(b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if _, ok := files["index"]; !ok {
		return nil, errors.New("no index in the site: build it first")
	}
	return files, nil
}

// SnapshotOptions say how to sign a snapshot.
type SnapshotOptions struct {
	SiteDir  string
	Key      ed25519.PrivateKey
	Expires  time.Duration
	Previous int64 // the last snapshot version seen, if known
	Now      time.Time
}

// Snapshot signs snapshot.json for a built site: the sha256 of every
// read-API file, a version that only rises (unix seconds of issuedAt,
// and past any previous version), and an expiry. The key must be a
// snapshot key in the site's keys.json.
func Snapshot(o SnapshotOptions) (*registry.SnapshotPayload, error) {
	keysRaw, err := os.ReadFile(filepath.Join(o.SiteDir, filepath.FromSlash(API), "keys.json"))
	if err != nil {
		return nil, fmt.Errorf("the site has no keys.json: %v", err)
	}
	var kp registry.KeysPayload
	if err := sig.PeekPayload(keysRaw, &kp); err != nil {
		return nil, err
	}
	keyID := sig.KeyID(sig.Public(o.Key))
	if _, ok := registry.KeyByID(kp.Snapshot, keyID); !ok {
		return nil, fmt.Errorf("the key %s isn't a snapshot key in keys.json", keyID)
	}
	files, err := SnapshotFiles(o.SiteDir)
	if err != nil {
		return nil, err
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)
	if o.Previous >= now.Unix() {
		now = time.Unix(o.Previous+1, 0).UTC()
	}
	if o.Expires <= 0 {
		o.Expires = 7 * 24 * time.Hour
	}
	sp := &registry.SnapshotPayload{
		Type: sig.TypeSnapshot, Registry: kp.Registry, Version: now.Unix(),
		IssuedAt: sig.FormatTime(now), Expires: sig.FormatTime(now.Add(o.Expires)), Files: files,
	}
	payload, err := jsonx.Compact(sp)
	if err != nil {
		return nil, err
	}
	env := sig.SealEnvelope(sig.TypeSnapshot, string(payload), o.Key)
	out, err := env.Marshal()
	if err != nil {
		return nil, err
	}
	return sp, os.WriteFile(filepath.Join(o.SiteDir, filepath.FromSlash(API), "snapshot.json"), out, 0o644)
}

// SortedKeys lists a map's keys.
func SortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

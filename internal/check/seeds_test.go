package check_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/fetch"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

const repoRoot = "../.."

var seeds = []struct{ name, version string }{{"hpresence", "0.7.2"}, {"htesla", "0.2.2"}}

// seedKeyID is the key the seeded releases were signed with. Release
// records never change, so this stays true whatever happens to the key
// later (retired or revoked, it stays in jon's record).
const seedKeyID = "ed25519:oVUI4pcw-jpCHGEyXl_j"

// TestSeedSignaturesVerify proves the seeded releases are format-compatible
// with what nodes already verify: the release payload rebuilt from each
// release.json verifies under the key jon published, the very signature
// the earlier registry served. It needs no network and no package, and
// holds whether that key is active, retired or revoked (a revocation is
// for the registry's check to act on, not this test).
func TestSeedSignaturesVerify(t *testing.T) {
	tree, err := registry.TreeFromDir(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	r := registry.Parse(tree)
	for _, s := range seeds {
		rel := r.Embers[s.name].Versions[s.version].Release
		if rel.Signature.KeyID != seedKeyID {
			t.Fatalf("%s %s: signed with %s", s.name, s.version, rel.Signature.KeyID)
		}
		key, _, _, _, err := registry.PublisherKeyFor(r.Publishers[rel.Publisher], rel.Signature.KeyID)
		if err != nil {
			t.Fatalf("%s %s: %v (a key leaves keys only for retiredKeys or revokedKeys)", s.name, s.version, err)
		}
		payload := sig.ReleasePayload(rel.Name, rel.Version, rel.Protocol, rel.Scopes, rel.ArtifactSHA256, rel.Publisher)
		if err := sig.Verify(key.PublicKey, []byte(payload), rel.Signature.Sig); err != nil {
			t.Errorf("%s %s: %v", s.name, s.version, err)
		}
	}
}

// TestSeedPackages checks the seeded packages themselves: their bytes hash
// to the signed sha256, they inspect cleanly, and their manifests match
// the signed releases. It reads the cache <repo>/.cache/packages, which
// `hlreg fetch --packages .cache/packages` fills from each source.url, and
// is skipped when the cache is empty (offline runs, CI).
func TestSeedPackages(t *testing.T) {
	dir := filepath.Join(repoRoot, ".cache", "packages")
	tree, err := registry.TreeFromDir(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	r := registry.Parse(tree)
	for _, s := range seeds {
		rel := r.Embers[s.name].Versions[s.version].Release
		if _, err := os.Stat(filepath.Join(dir, rel.ArtifactSHA256+".zip")); err != nil {
			t.Skipf("no cached package for %s %s (run: go run ./cmd/hlreg fetch --packages .cache/packages)", s.name, s.version)
		}
	}
	rep, err := check.Run(check.Options{RepoDir: repoRoot, InspectAll: true, Packages: &fetch.Resolver{Dir: dir, Offline: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Errors() {
		if strings.HasPrefix(p.Message, "package") {
			t.Errorf("%s: %s", p.File, p.Message)
		}
	}
	for _, s := range seeds {
		v := rep.Version(s.name, s.version)
		if v == nil || v.Package == nil || !v.Package.OK() {
			t.Fatalf("%s %s: %+v", s.name, s.version, v)
		}
		if v.Package.Class != "code" || v.Package.Manifest.Name != s.name || v.Package.Manifest.Version != s.version {
			t.Errorf("%s %s: class %s manifest %s %s", s.name, s.version, v.Package.Class, v.Package.Manifest.Name, v.Package.Manifest.Version)
		}
		if v.KeyFingerprint != "ed25519:a15508e29730fa3a421c61325e5fe3a1" {
			t.Errorf("%s: fingerprint %s", s.name, v.KeyFingerprint)
		}
	}
}

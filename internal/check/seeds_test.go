package check_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/fetch"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

const repoRoot = "../.."

var seeds = []struct{ name, version string }{{"hpresence", "0.7.2"}, {"htesla", "0.2.2"}}

// TestSeedSignaturesVerify proves the seeded releases are format-compatible
// with what nodes already verify: the release payload rebuilt from each
// release.json verifies under jon's published key, the very signature the
// earlier registry served. It needs no network and no package.
func TestSeedSignaturesVerify(t *testing.T) {
	tree, err := registry.TreeFromDir(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	r := registry.Parse(tree)
	jon := r.Publishers["jon"]
	if jon == nil || len(jon.Keys) != 1 || jon.Keys[0].KeyID != "ed25519:oVUI4pcw-jpCHGEyXl_j" {
		t.Fatalf("publisher jon: %+v", jon)
	}
	for _, s := range seeds {
		rel := r.Embers[s.name].Versions[s.version].Release
		payload := sig.ReleasePayload(rel.Name, rel.Version, rel.Protocol, rel.Scopes, rel.ArtifactSHA256, rel.Publisher)
		if err := sig.Verify(jon.Keys[0].PublicKey, []byte(payload), rel.Signature.Sig); err != nil {
			t.Errorf("%s %s: %v", s.name, s.version, err)
		}
		if _, _, err := r.VerifyRelease(s.name, s.version); err != nil {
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
		t.Errorf("%s: %s", p.File, p.Message)
	}
	for _, s := range seeds {
		v := rep.Version(s.name, s.version)
		if v == nil || v.Package == nil || !v.Package.OK() || v.SigErr != "" {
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

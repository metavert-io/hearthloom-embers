package site_test

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/fetch"
	"github.com/metavert-io/hearthloom-embers/internal/fixture"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
	"github.com/metavert-io/hearthloom-embers/internal/site"
)

// built makes a fixture registry with several cases and builds its site.
func built(t *testing.T) (*fixture.Registry, string) {
	t.Helper()
	r := fixture.New(t.TempDir())
	r.AddEmber("notes-helper", "MIT")
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0-rc.1"} {
		r.Approve(r.AddRelease("notes-helper", v, nil, fixture.TextPackage("notes-helper", v)), "text")
	}
	r.AddEmber("pinger", "MIT")
	r.Approve(r.AddRelease("pinger", "0.1.0", []string{"notify"}, fixture.CodePackage("pinger", "0.1.0", `"notify"`)), "code")
	r.AddEmber("waiting", "MIT")
	r.AddRelease("waiting", "1.0.0", nil, fixture.TextPackage("waiting", "1.0.0")) // never approved
	r.SignRevocations([]registry.Removal{{Name: "notes-helper", Version: "1.1.0", Action: "yanked", Reason: "Its recipe pointed at the wrong folder.", At: sig.FormatTime(r.Now)}})
	out := filepath.Join(t.TempDir(), "site")
	m, err := site.Load(check.Options{RepoDir: r.Dir, Packages: &fetch.Resolver{Dir: r.Packages, Offline: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := site.Build(site.Options{RepoDir: r.Dir, OutDir: out, PackagesDir: r.Packages}, m); err != nil {
		t.Fatal(err)
	}
	return r, out
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func TestBuildShape(t *testing.T) {
	r, out := built(t)
	api := filepath.Join(out, "registry", "v1")
	for _, f := range []string{".nojekyll", "CNAME", ".well-known/hearth-registry", "registry/v1/index", "registry/v1/keys.json",
		"registry/v1/revocations.json", "registry/v1/publishers/alice", "registry/v1/embers/notes-helper/index.html",
		"registry/v1/embers/notes-helper/1.0.0", "registry/v1/embers/notes-helper/1.1.0", "registry/v1/embers/pinger/0.1.0",
		"index.html", "embers/index.html", "embers/notes-helper/index.html", "publish/index.html", "terms/index.html",
		"security/index.html", "removed/index.html", "404.html", "assets/style.css", "assets/search.js"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	for _, f := range []string{"registry/v1/embers/waiting", "embers/waiting"} {
		if _, err := os.Stat(filepath.Join(out, f)); err == nil {
			t.Errorf("an unapproved ember was published at %s", f)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(out, "CNAME")); string(b) != "registry.example\n" {
		t.Errorf("CNAME %q", b)
	}

	var disc site.Discovery
	readJSON(t, filepath.Join(out, ".well-known", "hearth-registry"), &disc)
	if disc.Base != fixture.URL+"/registry/v1" || disc.Protocol != 1 || !disc.Static || disc.ReleasePayload != sig.ReleaseV1 ||
		disc.CounterSign.PublicKey != fixture.Entry(r.Approval).PublicKey || disc.Revocations == "" || disc.Snapshot == "" {
		t.Errorf("discovery: %+v", disc)
	}

	var index struct {
		Embers []site.EmberSummary `json:"embers"`
		Total  int                 `json:"total"`
	}
	readJSON(t, filepath.Join(api, "index"), &index)
	if index.Total != 2 || len(index.Embers) != 2 || index.Embers[0].Name != "notes-helper" {
		t.Fatalf("index: %+v", index)
	}
	nh := index.Embers[0]
	if nh.LatestVersion != "1.0.0" || !nh.KnowledgeOnly || nh.CloudEligible || nh.Contributes == nil ||
		len(nh.Contributes.Recipes) != 1 || nh.Contributes.Skills[0].Title != "tidy-notes" {
		t.Errorf("notes-helper summary: %+v", nh)
	}
	if index.Embers[1].KnowledgeOnly || index.Embers[1].Class != "code" {
		t.Errorf("pinger summary: %+v", index.Embers[1])
	}

	var page struct {
		Ember    site.EmberSummary     `json:"ember"`
		Versions []site.VersionSummary `json:"versions"`
	}
	readJSON(t, filepath.Join(api, "embers", "notes-helper", "index.html"), &page)
	var order []string
	for _, v := range page.Versions {
		order = append(order, v.Version)
		if !v.Countersigned {
			t.Errorf("%s not countersigned", v.Version)
		}
	}
	if strings.Join(order, ",") != "1.2.0-rc.1,1.1.0,1.0.0" || !page.Versions[1].Yanked {
		t.Errorf("versions: %v (yanked %v)", order, page.Versions[1].Yanked)
	}

	var rec site.VersionRecord
	readJSON(t, filepath.Join(api, "embers", "notes-helper", "1.0.0"), &rec)
	if rec.Download != fixture.URL+"/packages/"+rec.ArtifactSHA256+".zip" || rec.Countersign == nil || len(rec.Approvals) != 1 ||
		rec.Class != "text" || !strings.Contains(string(rec.Manifest), `"notes-helper"`) {
		t.Errorf("record: %+v", rec)
	}
	if _, err := os.Stat(filepath.Join(out, "packages", rec.ArtifactSHA256+".zip")); err != nil {
		t.Error("package not copied")
	}
	// a record's signatures verify as a node checks them
	pub := sig.EncodePublicKey(sig.Public(r.Alice))
	payload := sig.ReleasePayload(rec.Name, rec.Version, rec.Protocol, rec.Scopes, rec.ArtifactSHA256, rec.Publisher)
	if err := sig.Verify(pub, []byte(payload), rec.Signature.Sig); err != nil {
		t.Error(err)
	}
	if err := sig.Verify(disc.CounterSign.PublicKey, []byte(sig.ApprovalV1Payload(rec.ArtifactSHA256, rec.Countersign.ApprovedAt, rec.Countersign.Operator)), rec.Countersign.Sig); err != nil {
		t.Error(err)
	}

	// pages: a strict CSP, nothing loaded from another site
	external := regexp.MustCompile(`(?i)<(script|link|img|iframe)[^>]+(src|href)="(https?:)?//`)
	filepath.Walk(out, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".html") || strings.Contains(p, filepath.Join("registry", "v1")) {
			return err
		}
		b, _ := os.ReadFile(p)
		if !strings.Contains(string(b), `http-equiv="Content-Security-Policy" content="default-src 'none'`) {
			t.Errorf("%s: no CSP", p)
		}
		if external.Match(b) {
			t.Errorf("%s loads something from another site", p)
		}
		return nil
	})
	gallery, _ := os.ReadFile(filepath.Join(out, "embers", "index.html"))
	if !strings.Contains(string(gallery), `data-search="notes-helper`) || !strings.Contains(string(gallery), `href="/embers/pinger/"`) {
		t.Error("gallery doesn't list the embers")
	}
	removed, _ := os.ReadFile(filepath.Join(out, "removed", "index.html"))
	if !strings.Contains(string(removed), "wrong folder") {
		t.Error("removals page doesn't show the reason")
	}
}

func TestBuildRefusesAForeignFolder(t *testing.T) {
	r := fixture.New(t.TempDir())
	out := t.TempDir()
	os.WriteFile(filepath.Join(out, "precious.txt"), []byte("x"), 0o644)
	m, err := site.Load(check.Options{RepoDir: r.Dir, Packages: &fetch.Resolver{Dir: r.Packages, Offline: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := site.Build(site.Options{RepoDir: r.Dir, OutDir: out, PackagesDir: r.Packages}, m); err == nil {
		t.Fatal("wrote into a folder hlreg didn't build")
	}
}

func TestBuildRefusesARegistryThatDoesntCheck(t *testing.T) {
	r := fixture.New(t.TempDir())
	r.AddEmber("bad", "MIT")
	rel := r.AddRelease("bad", "1.0.0", nil, fixture.TextPackage("bad", "1.0.0"))
	rel.Version = "2.0.0"
	r.WriteJSON(registry.ReleasePath("bad", "1.0.0"), rel)
	if _, err := site.Load(check.Options{RepoDir: r.Dir, Packages: &fetch.Resolver{Dir: r.Packages, Offline: true}}); err == nil {
		t.Fatal("loaded a registry with errors")
	}
}

func TestSnapshot(t *testing.T) {
	r, out := built(t)
	files, err := site.SnapshotFiles(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"index", "embers/notes-helper", "embers/notes-helper/1.0.0", "embers/pinger/0.1.0", "publishers/alice", "keys.json", "revocations.json"} {
		if files[k] == "" {
			t.Errorf("no hash for %s", k)
		}
	}
	served, _ := os.ReadFile(filepath.Join(out, "registry", "v1", "embers", "notes-helper", "index.html"))
	if files["embers/notes-helper"] != sig.SHA256Hex(served) {
		t.Error("embers/<name> isn't hashed as the bytes served for it")
	}
	if _, ok := files["embers/notes-helper/index.html"]; ok {
		t.Error("index.html listed under its file name, not the path a client asks for")
	}
	now := time.Now().UTC().Truncate(time.Second)
	sp, err := site.Snapshot(site.SnapshotOptions{SiteDir: out, Key: r.Snapshot, Expires: 7 * 24 * time.Hour, Previous: now.Unix() + 100, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if sp.Version != now.Unix()+101 {
		t.Errorf("version %d didn't go past the previous one", sp.Version)
	}
	raw, _ := os.ReadFile(filepath.Join(out, "registry", "v1", "snapshot.json"))
	var got registry.SnapshotPayload
	if _, err := sig.OpenEnvelope(raw, sig.TypeSnapshot, []ed25519.PublicKey{sig.Public(r.Snapshot)}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Registry != fixture.URL || got.Files["index"] != files["index"] {
		t.Errorf("snapshot payload: %+v", got)
	}
	if _, err := site.Snapshot(site.SnapshotOptions{SiteDir: out, Key: r.Approval}); err == nil {
		t.Error("signed a snapshot with a key that isn't a snapshot key")
	}
}

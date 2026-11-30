package check_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/fetch"
	"github.com/metavert-io/hearthloom-embers/internal/fixture"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// base makes a registry with alice's text ember notes-helper 1.0.0,
// approved, committed; it returns the fixture and the base commit.
func base(t *testing.T) (*fixture.Registry, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	r := fixture.New(dir)
	r.AddEmber("notes-helper", "MIT")
	rel := r.AddRelease("notes-helper", "1.0.0", nil, fixture.TextPackage("notes-helper", "1.0.0"))
	r.Approve(rel, "text")
	r.SignRevocations(nil)
	os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".cache/\n"), 0o644)
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "base")
	return r, git(t, dir, "rev-parse", "HEAD")
}

func run(t *testing.T, r *fixture.Registry, opts check.Options) *check.Report {
	t.Helper()
	opts.RepoDir = r.Dir
	if opts.Packages == nil {
		opts.Packages = &fetch.Resolver{Dir: r.Packages, Offline: true}
	}
	if opts.AuthorID != 0 && opts.AuthorCreatedAt == "" {
		opts.AuthorCreatedAt = "2020-01-01T00:00:00Z"
	}
	rep, err := check.Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func errorsHave(rep *check.Report, sub string) bool {
	for _, p := range rep.Errors() {
		if strings.Contains(p.File+": "+p.Message, sub) {
			return true
		}
	}
	return false
}

func wantError(t *testing.T, rep *check.Report, sub string) {
	t.Helper()
	if !errorsHave(rep, sub) {
		t.Fatalf("want an error containing %q; errors: %v", sub, rep.Errors())
	}
}

func wantClean(t *testing.T, rep *check.Report) {
	t.Helper()
	if errs := rep.Errors(); len(errs) > 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
}

func TestBaseIsClean(t *testing.T) {
	r, sha := base(t)
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID, RequireApprovals: true})
	wantClean(t, rep)
	v := rep.Version("notes-helper", "1.0.0")
	if v == nil || !v.Listable || v.New {
		t.Fatalf("version: %+v", v)
	}
}

func TestPublisherMayAddAVersion(t *testing.T) {
	r, sha := base(t)
	r.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID})
	wantClean(t, rep)
	v := rep.Version("notes-helper", "1.1.0")
	if !v.New || !v.Reviewed || v.Prev != "1.0.0" || v.PrevPackage == nil {
		t.Fatalf("new version: new=%v reviewed=%v prev=%q", v.New, v.Reviewed, v.Prev)
	}
	// ... but it isn't approved, so the approvals status fails
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID, RequireApprovals: true}), "needs a v1 countersign and a v2 public approval")
}

func TestStrangerMayNotTouchAnotherPublishersEmber(t *testing.T) {
	r, sha := base(t)
	r.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: 2002, AuthorLogin: "mallory"}), "only the GitHub accounts publisher \"alice\" names")
}

func TestNewPublisherRegistersThemselves(t *testing.T) {
	r, sha := base(t)
	bob := fixture.Key("bob")
	pub := func(id int64) registry.Publisher {
		return registry.Publisher{Handle: "bob", DisplayName: "Bob",
			Keys:     []registry.PublisherKey{{KeyID: sig.KeyID(sig.Public(bob)), Alg: "ed25519", PublicKey: sig.EncodePublicKey(sig.Public(bob))}},
			Identity: registry.Identity{GitHub: &registry.GitHubIdentity{ID: id, Login: "bob"}}}
	}
	r.WriteJSON(registry.PublisherPath("bob"), pub(2002))
	wantClean(t, run(t, r, check.Options{BaseRev: sha, AuthorID: 2002}))
	r.WriteJSON(registry.PublisherPath("bob"), pub(9999))
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: 2002}), "must name its author's own GitHub account")
	r.WriteJSON(registry.PublisherPath("bob"), pub(2002))
	young := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: 2002, AuthorCreatedAt: young}), "at least 14 days old")
}

func TestOnlyMaintainersChangeRegistryFiles(t *testing.T) {
	r, sha := base(t)
	cfg := r.Config
	cfg.CodePublishers = append(cfg.CodePublishers, "bob")
	r.WriteJSON(registry.ConfigFile, cfg)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "only a maintainer may change this file")
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID})
	wantClean(t, rep)
	if !rep.Maintainer {
		t.Fatal("maintainer not recognised")
	}
	// tracked files outside the registry's source too
	git(t, r.Dir, "checkout", "-q", "--", registry.ConfigFile)
	os.WriteFile(filepath.Join(r.Dir, ".gitignore"), []byte(".cache/\nmore\n"), 0o644)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), ".gitignore: only a maintainer")
}

func TestApprovalsAndReleasesAreNotThePublishersToChange(t *testing.T) {
	r, sha := base(t)
	os.Remove(filepath.Join(r.Dir, filepath.FromSlash(registry.ApprovalPath("notes-helper", "1.0.0"))))
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "only a maintainer may change or remove an approval")
	git(t, r.Dir, "checkout", "-q", "--", ".")
	// a merged release record never changes, whoever asks
	rel := r.AddRelease("notes-helper", "1.0.0", []string{}, fixture.TextPackage("notes-helper", "1.0.0"))
	rel.Source.URL = "https://code.example/elsewhere.zip"
	r.WriteJSON(registry.ReleasePath("notes-helper", "1.0.0"), rel)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID}), "a merged release record can't change")
}

func TestMovingAnEmberNeedsAMaintainer(t *testing.T) {
	r, sha := base(t)
	bob := fixture.Key("bob")
	r.WriteJSON(registry.PublisherPath("bob"), registry.Publisher{Handle: "bob", DisplayName: "Bob",
		Keys:     []registry.PublisherKey{{KeyID: sig.KeyID(sig.Public(bob)), Alg: "ed25519", PublicKey: sig.EncodePublicKey(sig.Public(bob))}},
		Identity: registry.Identity{GitHub: &registry.GitHubIdentity{ID: r.AliceGitHubID, Login: "alice"}}})
	raw, _ := os.ReadFile(filepath.Join(r.Dir, "embers/notes-helper/ember.json"))
	r.Write("embers/notes-helper/ember.json", []byte(strings.Replace(string(raw), `"publisher": "alice"`, `"publisher": "bob"`, 1)))
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "moving notes-helper from publisher alice to bob")
}

func TestTamperedPackagesAndRecordsAreRefused(t *testing.T) {
	r, sha := base(t)
	rel := r.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	// bytes that don't match the release's sha256
	os.WriteFile(filepath.Join(r.Packages, rel.ArtifactSHA256+".zip"), fixture.TextPackage("notes-helper", "9.9.9"), 0o644)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "sha256 is")
	// a record whose scopes aren't what was signed
	rel = r.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	rel.Scopes = []string{"read"}
	r.WriteJSON(registry.ReleasePath("notes-helper", "1.1.0"), rel)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "publisher signature")
	// a package that asks for more than its release names
	pkg := fixture.CodePackage("notes-helper", "1.2.0", `"read", "ingest"`)
	r.AddRelease("notes-helper", "1.2.0", []string{"read"}, pkg)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "the package asks for [read, ingest]")
	// a package that says it's another version
	r.AddRelease("notes-helper", "1.3.0", nil, fixture.TextPackage("notes-helper", "1.4.0"))
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "the package says it's version \"1.4.0\"")
}

func TestApprovalMustMatchTheRelease(t *testing.T) {
	r, sha := base(t)
	rel := r.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	r.Approve(rel, "code") // approved under the wrong class
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID}), "approved as code, but the package is text")
	// an approval copied from another version doesn't verify
	old, _ := os.ReadFile(filepath.Join(r.Dir, filepath.FromSlash(registry.ApprovalPath("notes-helper", "1.0.0"))))
	r.Write(registry.ApprovalPath("notes-helper", "1.1.0"), old)
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID, RequireApprovals: true})
	wantError(t, rep, "doesn't verify")
	// a PR can't approve itself: an approval by any key but the registry's fails
	r2, sha2 := base(t)
	rel2 := r2.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	r2.Approval = fixture.Key("someone-elses-key")
	r2.Approve(rel2, "text")
	wantError(t, run(t, r2, check.Options{BaseRev: sha2, AuthorID: r2.AliceGitHubID, RequireApprovals: true}), "isn't an approval key in keys.json")
}

func TestCodeEmberRules(t *testing.T) {
	r, sha := base(t)
	cfg := r.Config
	cfg.CodePublishers = nil
	r.WriteJSON(registry.ConfigFile, cfg)
	git(t, r.Dir, "commit", "-q", "-am", "no code publishers")
	sha = git(t, r.Dir, "rev-parse", "HEAD")
	r.AddEmber("pinger", "MIT")
	r.AddRelease("pinger", "0.1.0", []string{"notify"}, fixture.CodePackage("pinger", "0.1.0", `"notify"`))
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID}), "only invited publishers may list code embers")
	r.AddEmber("pinger", "CC-BY-4.0")
	rel := r.AddRelease("pinger", "0.1.0", []string{"notify"}, fixture.CodePackage("pinger", "0.1.0", `"notify"`))
	rel.Source.Commit, rel.Source.Repository = "", ""
	r.WriteJSON(registry.ReleasePath("pinger", "0.1.0"), rel)
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID})
	wantError(t, rep, "source.repository and source.commit")
	wantError(t, rep, "needs an OSI-approved licence")
}

func TestNameRules(t *testing.T) {
	r, sha := base(t)
	r.AddEmber("official-notes", "MIT")
	r.AddRelease("official-notes", "1.0.0", nil, fixture.TextPackage("official-notes", "1.0.0"))
	r.AddEmber("notes-helpr", "MIT")
	r.AddRelease("notes-helpr", "1.0.0", nil, fixture.TextPackage("notes-helpr", "1.0.0"))
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID})
	wantError(t, rep, "names starting \"official-\" are reserved")
	found := false
	for _, w := range rep.Warnings() {
		if strings.Contains(w.Message, "reads like notes-helper") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no lookalike warning: %v", rep.Warnings())
	}
}

func TestKeysMustBeSignedByThePinnedRoot(t *testing.T) {
	r, sha := base(t)
	r.Root = fixture.Key("another-root")
	r.SignKeys()
	cfg := r.Config
	cfg.RootKeys = []registry.KeyEntry{fixture.Entry(r.Root)} // the PR also pins its own root...
	r.WriteJSON(registry.ConfigFile, cfg)
	// ...but the base's pin is what counts in a pull request
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID}), "no valid signature by a trusted key")
	r2, _ := base(t)
	cfg2 := r2.Config
	cfg2.CounterSignKeyID = fixture.Entry(r2.Snapshot).KeyID
	r2.WriteJSON(registry.ConfigFile, cfg2)
	wantError(t, run(t, r2, check.Options{}), "isn't one of keys.json's approval keys")
}

func TestRemovalsMustBeSigned(t *testing.T) {
	r, sha := base(t)
	r.WriteJSON(registry.RemovedFileName, registry.RemovedFile{Entries: []registry.Removal{{Name: "notes-helper", Version: "1.0.0", Action: "yanked", Reason: "Test.", At: sig.FormatTime(r.Now)}}})
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID}), "sign it again")
	r.SignRevocations([]registry.Removal{{Name: "notes-helper", Version: "1.0.0", Action: "yanked", Reason: "Test.", At: sig.FormatTime(r.Now)}})
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID})
	wantClean(t, rep)
	if v := rep.Version("notes-helper", "1.0.0"); v.Removal == nil || !v.Listable {
		t.Fatalf("a yanked version stays listed (not latest): %+v", v.Removal)
	}
	r.SignRevocations([]registry.Removal{{Name: "notes-helper", Version: "*", Action: "blocked", Reason: "Test.", At: sig.FormatTime(r.Now)}})
	if v := run(t, r, check.Options{}).Version("notes-helper", "1.0.0"); v.Listable {
		t.Fatal("a blocked version is listed")
	}
}

func TestUnknownFilesAndDuplicateKeys(t *testing.T) {
	r, _ := base(t)
	r.Write("embers/notes-helper/1.0.0/notes.txt", []byte("hi"))
	r.Write("publishers/eve.json", []byte(`{"handle": "eve", "handle": "alice"}`))
	rep := run(t, r, check.Options{})
	wantError(t, rep, "no registry file belongs here")
	wantError(t, rep, "appears twice")
}

func TestRootRotation(t *testing.T) {
	r, sha := base(t)
	oldRoot, newRoot := r.Root, fixture.Key("new-root")
	// the rotation: the new list names only the new root, retires the old
	// one, and is signed by both; registry.json pins the new root
	r.SignKeysWith(2, []registry.KeyEntry{fixture.Entry(newRoot)}, []registry.KeyEntry{fixture.Entry(oldRoot)}, oldRoot, newRoot)
	cfg := r.Config
	cfg.RootKeys = []registry.KeyEntry{fixture.Entry(newRoot)}
	r.WriteJSON(registry.ConfigFile, cfg)
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID, RequireApprovals: true})
	wantClean(t, rep) // verified against the base's pin: the old root
	if len(rep.Keys.RetiredRoot) != 1 || rep.Keys.Root[0].KeyID != fixture.Entry(newRoot).KeyID {
		t.Fatalf("rotated keys: %+v", rep.Keys)
	}
	git(t, r.Dir, "commit", "-q", "-am", "rotate the root")
	rotated := git(t, r.Dir, "rev-parse", "HEAD")
	// afterwards a list the old root signs alone counts for nothing
	r.SignKeysWith(3, []registry.KeyEntry{fixture.Entry(oldRoot)}, nil, oldRoot)
	cfg.RootKeys = []registry.KeyEntry{fixture.Entry(oldRoot)}
	r.WriteJSON(registry.ConfigFile, cfg)
	wantError(t, run(t, r, check.Options{BaseRev: rotated, AuthorID: r.MaintainerID}), "no valid signature by a trusted key")
	// a rotation that isn't signed by the outgoing root fails against the old pin
	r2, sha2 := base(t)
	r2.SignKeysWith(2, []registry.KeyEntry{fixture.Entry(newRoot)}, []registry.KeyEntry{fixture.Entry(r2.Root)}, newRoot)
	cfg2 := r2.Config
	cfg2.RootKeys = []registry.KeyEntry{fixture.Entry(newRoot)}
	r2.WriteJSON(registry.ConfigFile, cfg2)
	wantError(t, run(t, r2, check.Options{BaseRev: sha2, AuthorID: r2.MaintainerID}), "no valid signature by a trusted key")
}

func TestRetiredPublisherKeyCountsOnlyBeforeItRetired(t *testing.T) {
	r, _ := base(t)
	rel := r.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	r.Approve(rel, "text") // approved 30 minutes ago
	alice := r.Alice
	retire := func(at time.Time) {
		r.WriteJSON(registry.PublisherPath("alice"), registry.Publisher{Handle: "alice", DisplayName: "Alice",
			Keys:        []registry.PublisherKey{{KeyID: sig.KeyID(sig.Public(fixture.Key("alice-2"))), Alg: "ed25519", PublicKey: sig.EncodePublicKey(sig.Public(fixture.Key("alice-2")))}},
			RetiredKeys: []registry.PublisherKey{{KeyID: sig.KeyID(sig.Public(alice)), Alg: "ed25519", PublicKey: sig.EncodePublicKey(sig.Public(alice)), RetiredAt: sig.FormatTime(at)}},
			Identity:    registry.Identity{GitHub: &registry.GitHubIdentity{ID: r.AliceGitHubID, Login: "alice"}}})
	}
	retire(r.Now) // retired after it was approved: still counts
	wantClean(t, run(t, r, check.Options{RequireApprovals: true}))
	retire(r.Now.Add(-2 * time.Hour)) // retired before the approval: no longer
	wantError(t, run(t, r, check.Options{}), "was retired at")
	// an unapproved version signed with a retired key is refused too
	r.AddRelease("notes-helper", "1.2.0", nil, fixture.TextPackage("notes-helper", "1.2.0"))
	wantError(t, run(t, r, check.Options{}), "embers/notes-helper/1.2.0/release.json: key")
}

// A pull request that changes only what a package is judged by must
// re-inspect the versions it judges: deploy inspects them all.
func TestRuleChangesReinspectListedVersions(t *testing.T) {
	r, _ := base(t)
	r.AddEmber("pinger", "MIT")
	rel := r.AddRelease("pinger", "0.1.0", []string{"notify"}, fixture.CodePackage("pinger", "0.1.0", `"notify"`))
	r.Approve(rel, "code")
	git(t, r.Dir, "add", "-A")
	git(t, r.Dir, "commit", "-q", "-m", "a code ember")
	sha := git(t, r.Dir, "rev-parse", "HEAD")
	wantClean(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID, RequireApprovals: true}))
	// only ember.json changes: a licence a code ember may not use
	r.AddEmber("pinger", "CC-BY-4.0")
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID})
	wantError(t, rep, "needs an OSI-approved licence")
	if v := rep.Version("pinger", "0.1.0"); !v.Reviewed {
		t.Fatal("not re-inspected")
	}
	// only registry.json changes: the publisher is no longer invited
	git(t, r.Dir, "checkout", "-q", "--", ".")
	cfg := r.Config
	cfg.CodePublishers = nil
	r.WriteJSON(registry.ConfigFile, cfg)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID}), `takes "alice" off registry.json's codePublishers`)
}

func TestRotationMustVerifyUnderTheNewPin(t *testing.T) {
	r, sha := base(t)
	oldRoot, newRoot := r.Root, fixture.Key("new-root")
	// signed by the outgoing root only: passes the base's pin, would fail deploy's
	r.SignKeysWith(2, []registry.KeyEntry{fixture.Entry(newRoot)}, []registry.KeyEntry{fixture.Entry(oldRoot)}, oldRoot)
	cfg := r.Config
	cfg.RootKeys = []registry.KeyEntry{fixture.Entry(newRoot)}
	r.WriteJSON(registry.ConfigFile, cfg)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID}), "must verify under them too")
	// a pin keys.json doesn't list as a root
	r.SignKeysWith(2, []registry.KeyEntry{fixture.Entry(newRoot)}, []registry.KeyEntry{fixture.Entry(oldRoot)}, oldRoot, newRoot)
	cfg.RootKeys = []registry.KeyEntry{fixture.Entry(newRoot), fixture.Entry(oldRoot)}
	r.WriteJSON(registry.ConfigFile, cfg)
	wantError(t, run(t, r, check.Options{BaseRev: sha, AuthorID: r.MaintainerID}), "which keys.json doesn't list as a root")
}

func TestHiddenFilesAreSeen(t *testing.T) {
	r, sha := base(t)
	r.Write("embers/notes-helper/.notes", []byte("x"))
	r.Write("registry/.hidden/keys.json", []byte("x"))
	rep := run(t, r, check.Options{BaseRev: sha, AuthorID: r.AliceGitHubID})
	wantError(t, rep, "embers/notes-helper/.notes: a hidden file")
	wantError(t, rep, "registry/.hidden/keys.json: only a maintainer")
	seen := false
	for _, ch := range rep.Changes {
		seen = seen || ch.Path == "embers/notes-helper/.notes"
	}
	if !seen {
		t.Fatal("the hidden file isn't among the pull request's changes")
	}
	// once on main, the working tree and the base agree: no phantom deletion
	git(t, r.Dir, "add", "-A")
	git(t, r.Dir, "commit", "-q", "-m", "hidden")
	head := git(t, r.Dir, "rev-parse", "HEAD")
	if rep := run(t, r, check.Options{BaseRev: head, AuthorID: r.AliceGitHubID}); len(rep.Changes) != 0 {
		t.Fatalf("changes against itself: %+v", rep.Changes)
	}
}

func TestStatedTimesAreNotInTheFuture(t *testing.T) {
	r, _ := base(t)
	later := sig.FormatTime(time.Now().Add(2 * time.Hour))
	r.SignRevocations([]registry.Removal{{Name: "notes-helper", Version: "1.0.0", Action: "yanked", Reason: "Test.", At: later}})
	wantError(t, run(t, r, check.Options{}), "is in the future")
	r2, _ := base(t)
	rel := r2.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	r2.Now = time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second)
	r2.Approve(rel, "text") // approved 2.5 hours from now
	wantError(t, run(t, r2, check.Options{}), "approvedAt: "+sig.FormatTime(r2.Now.Add(-30*time.Minute))+" is in the future")
}

func TestRegistryURLHasNoTrailingSlash(t *testing.T) {
	r, _ := base(t)
	cfg := r.Config
	cfg.URL += "/"
	r.WriteJSON(registry.ConfigFile, cfg)
	wantError(t, run(t, r, check.Options{}), "no trailing slash")
}

// Deploy leaves out a version whose package can't be got, rather than
// stopping the whole site; a pull request's check still fails on it.
func TestUnlistMissingPackage(t *testing.T) {
	r, _ := base(t)
	rel := r.AddRelease("notes-helper", "1.1.0", nil, fixture.TextPackage("notes-helper", "1.1.0"))
	r.Approve(rel, "text")
	os.Remove(filepath.Join(r.Packages, rel.ArtifactSHA256+".zip"))
	wantError(t, run(t, r, check.Options{InspectAll: true, RequireApprovals: true}), "package: package")
	rep := run(t, r, check.Options{InspectAll: true, RequireApprovals: true, UnlistMissing: true})
	wantClean(t, rep)
	if v := rep.Version("notes-helper", "1.1.0"); v.Listable || v.PackageErr == "" {
		t.Fatalf("listed without its package: %+v", v)
	}
	if v := rep.Version("notes-helper", "1.0.0"); !v.Listable {
		t.Fatal("the other version was unlisted too")
	}
}

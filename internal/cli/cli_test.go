package cli

import (
	"bytes"
	"errors"
	"flag"
	"os"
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

type testEnv struct {
	*Env
	out, errb *bytes.Buffer
	vars      map[string]string
}

func newEnv() *testEnv {
	te := &testEnv{out: &bytes.Buffer{}, errb: &bytes.Buffer{}, vars: map[string]string{}}
	te.Env = &Env{
		Stdout: te.out, Stderr: te.errb,
		Getenv:           func(k string) string { return te.vars[k] },
		Unsetenv:         func(k string) error { delete(te.vars, k); return nil },
		StdoutIsTerminal: func() bool { return false },
		TTYPath:          filepath.Join(os.TempDir(), "hlreg-no-such-tty"),
		Now:              time.Now,
	}
	return te
}

func (te *testEnv) run(args ...string) int {
	te.out.Reset()
	te.errb.Reset()
	return Main(te.Env, args)
}

func TestHelpForEveryCommand(t *testing.T) {
	te := newEnv()
	for _, args := range [][]string{{"check", "-h"}, {"fetch", "-h"}, {"build", "-h"}, {"approve", "-h"}, {"keys", "root-init", "-h"},
		{"keys", "new", "-h"}, {"keys", "sign", "-h"}, {"snapshot", "-h"}, {"revoke", "-h"}, {"revocations", "sign", "-h"}, {"-h"}} {
		if code := te.run(args...); code != 0 {
			t.Errorf("%v: exit %d", args, code)
		}
		if te.errb.Len()+te.out.Len() == 0 {
			t.Errorf("%v: printed nothing", args)
		}
	}
	if code := te.run("nonsense"); code != 2 {
		t.Errorf("unknown command: exit %d", code)
	}
	if code := te.run("approve", "just-a-name"); code != 2 {
		t.Errorf("approve with one argument: exit %d", code)
	}
}

func unapproved(t *testing.T) *fixture.Registry {
	t.Helper()
	r := fixture.New(t.TempDir())
	r.AddEmber("notes-helper", "MIT")
	r.AddRelease("notes-helper", "1.0.0", nil, fixture.TextPackage("notes-helper", "1.0.0"))
	return r
}

func TestApproveRefusesWithoutATerminal(t *testing.T) {
	r := unapproved(t)
	approval := filepath.Join(r.Dir, filepath.FromSlash(registry.ApprovalPath("notes-helper", "1.0.0")))
	notATTY := filepath.Join(t.TempDir(), "plain-file")
	os.WriteFile(notATTY, []byte("notes-helper\n"), 0o644)
	for name, path := range map[string]string{"no tty at all": filepath.Join(t.TempDir(), "missing"), "a plain file": notATTY} {
		te := newEnv()
		te.TTYPath = path
		te.vars["APPROVAL_KEY"] = sig.EncodeSeed(r.Approval.Seed())
		err := runApprove(te.Env, []string{"notes-helper", "1.0.0", "--repo", r.Dir, "--offline"})
		if !errors.Is(err, ErrNoTTY) {
			t.Errorf("%s: want ErrNoTTY, got %v", name, err)
		}
		if _, err := os.Stat(approval); err == nil {
			t.Fatalf("%s: an approval was written", name)
		}
		if !strings.Contains(te.out.String(), "notes-helper 1.0.0") {
			t.Errorf("%s: the review wasn't printed first", name)
		}
		if _, still := te.vars["APPROVAL_KEY"]; still {
			t.Errorf("%s: APPROVAL_KEY left in the environment", name)
		}
		if strings.Contains(te.out.String()+te.errb.String(), te.vars["APPROVAL_KEY"]+sig.EncodeSeed(r.Approval.Seed())) {
			t.Errorf("%s: the key was printed", name)
		}
	}
	// a character device that never answers (/dev/null) isn't a yes either
	if st, err := os.Stat("/dev/null"); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		te := newEnv()
		te.TTYPath = "/dev/null"
		te.vars["APPROVAL_KEY"] = sig.EncodeSeed(r.Approval.Seed())
		if err := runApprove(te.Env, []string{"notes-helper", "1.0.0", "--repo", r.Dir, "--offline"}); err == nil {
			t.Fatal("approved with no answer")
		}
		if _, err := os.Stat(approval); err == nil {
			t.Fatal("an approval was written with no answer")
		}
	}
}

func TestApproveNeedsTheApprovalKey(t *testing.T) {
	r := unapproved(t)
	te := newEnv()
	if err := runApprove(te.Env, []string{"notes-helper", "1.0.0", "--repo", r.Dir, "--offline"}); err == nil || !strings.Contains(err.Error(), "APPROVAL_KEY isn't set") {
		t.Fatalf("got %v", err)
	}
	te.vars["APPROVAL_KEY"] = sig.EncodeSeed(fixture.Key("not-an-approval-key").Seed())
	if err := runApprove(te.Env, []string{"notes-helper", "1.0.0", "--repo", r.Dir, "--offline"}); err == nil || !strings.Contains(err.Error(), "isn't an approval key") {
		t.Fatalf("got %v", err)
	}
	te.vars["APPROVAL_KEY"] = "c2VjcmV0LXNlZWQtdGhhdC1pcy10b28tc2hvcnQ="
	err := runApprove(te.Env, []string{"notes-helper", "1.0.0", "--repo", r.Dir, "--offline"})
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("a bad key must fail without being echoed: %v", err)
	}
}

func TestKeysNewRefusesATerminal(t *testing.T) {
	te := newEnv()
	te.StdoutIsTerminal = func() bool { return true }
	if code := te.run("keys", "new", "--role", "approval"); code != 1 || te.out.Len() != 0 {
		t.Fatalf("exit %d, stdout %q", code, te.out.String())
	}
	te.StdoutIsTerminal = func() bool { return false }
	if code := te.run("keys", "new", "--role", "snapshot"); code != 0 {
		t.Fatalf("exit %d: %s", code, te.errb.String())
	}
	if _, err := sig.ParseSeed(te.out.String()); err != nil {
		t.Fatalf("stdout isn't a seed: %v", err)
	}
	if !strings.Contains(te.errb.String(), "fingerprint: ed25519:") || strings.Contains(te.errb.String(), te.out.String()) {
		t.Fatal("stderr must carry the public key, never the seed")
	}
}

func TestKeyCeremonyEndToEnd(t *testing.T) {
	r := unapproved(t)
	// start from a registry with no keys, as the real one does
	os.Remove(filepath.Join(r.Dir, filepath.FromSlash(registry.KeysFile)))
	cfg := r.Config
	cfg.RootKeys, cfg.CounterSignKeyID = nil, ""
	r.WriteJSON(registry.ConfigFile, cfg)

	te := newEnv()
	rootPath := filepath.Join(t.TempDir(), "root.key")
	if code := te.run("keys", "root-init", "--out", rootPath); code != 0 {
		t.Fatal(te.errb.String())
	}
	if st, _ := os.Stat(rootPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("root key mode %o", st.Mode().Perm())
	}
	seed, _ := os.ReadFile(rootPath)
	if strings.Contains(te.out.String(), strings.TrimSpace(string(seed))) {
		t.Fatal("root-init printed the seed")
	}
	if code := te.run("keys", "root-init", "--out", rootPath); code != 1 {
		t.Fatal("root-init overwrote a key")
	}
	newKey := func(role string) (string, string) {
		te.run("keys", "new", "--role", role, "--json")
		seed := te.out.String()
		k, err := sig.ParseSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		return seed, sig.EncodePublicKey(sig.Public(k))
	}
	apprSeed, apprPub := newKey("approval")
	snapSeed, snapPub := newKey("snapshot")
	if code := te.run("keys", "sign", "--repo", r.Dir, "--root", rootPath, "--approval", apprPub, "--snapshot", snapPub, "--expires", "30d"); code != 0 {
		t.Fatal(te.errb.String())
	}
	if !strings.Contains(te.out.String(), "version 1") {
		t.Fatalf("keys sign: %s", te.out.String())
	}
	te.run("keys", "sign", "--repo", r.Dir, "--root", rootPath, "--approval", apprPub, "--snapshot", snapPub)
	if !strings.Contains(te.out.String(), "version 2") {
		t.Fatalf("second sign: %s", te.out.String())
	}
	// a root rotation: the new list names only the new root, retires the
	// old one, is signed by both, and registry.json pins the new root
	newRootPath := filepath.Join(t.TempDir(), "root2.key")
	te.run("keys", "root-init", "--out", newRootPath, "--json")
	oldPub := pubOf(t, rootPath)
	if code := te.run("keys", "sign", "--repo", r.Dir, "--root", rootPath, "--root", newRootPath, "--retired-root", oldPub,
		"--approval", apprPub, "--snapshot", snapPub, "--json"); code != 0 {
		t.Fatal(te.errb.String())
	}
	if !strings.Contains(te.out.String(), `"retiredRoot"`) || !strings.Contains(te.out.String(), `"version": 3`) {
		t.Fatalf("rotation: %s", te.out.String())
	}
	if code := te.run("keys", "sign", "--repo", r.Dir, "--root", newRootPath, "--retired-root", oldPub, "--approval", apprPub, "--snapshot", snapPub); code != 2 {
		t.Fatal("a retired root that doesn't sign was accepted")
	}
	// revocations, then a check that passes with the new keys
	te.vars["APPROVAL_KEY"] = apprSeed
	if code := te.run("revocations", "sign", "--repo", r.Dir); code != 0 {
		t.Fatal(te.errb.String())
	}
	if code := te.run("check", "--repo", r.Dir, "--offline", "--packages", r.Packages); code != 0 {
		t.Fatalf("check after the ceremony: %s", te.errb.String())
	}
	// a removal must be signed before it checks
	if code := te.run("revoke", "notes-helper", "1.0.0", "--repo", r.Dir, "--action", "yanked", "--reason", "Testing removals."); code != 0 {
		t.Fatal(te.errb.String())
	}
	if code := te.run("check", "--repo", r.Dir, "--offline", "--packages", r.Packages); code != 1 {
		t.Fatal("check passed with an unsigned removal")
	}
	te.vars["APPROVAL_KEY"] = apprSeed
	te.run("revocations", "sign", "--repo", r.Dir)
	if code := te.run("check", "--repo", r.Dir, "--offline", "--packages", r.Packages); code != 0 {
		t.Fatalf("check after signing the removal: %s", te.errb.String())
	}
	// approvals are required in publish mode
	if code := te.run("check", "--repo", r.Dir, "--offline", "--packages", r.Packages, "--require-approvals"); code != 1 {
		t.Fatal("an unapproved version passed --require-approvals")
	}
	_ = snapSeed
}

func pubOf(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k, err := sig.ParseSeed(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return sig.EncodePublicKey(sig.Public(k))
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "365d": 365 * 24 * time.Hour, "12h": 12 * time.Hour} {
		if got, err := parseDuration(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "d", "-1d", "1.5d", "x", "0d"} {
		if _, err := parseDuration(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestApproveJSONKeepsStdoutForTheJSON(t *testing.T) {
	r := unapproved(t)
	te := newEnv()
	te.vars["APPROVAL_KEY"] = sig.EncodeSeed(r.Approval.Seed())
	if err := runApprove(te.Env, []string{"notes-helper", "1.0.0", "--repo", r.Dir, "--offline", "--json"}); !errors.Is(err, ErrNoTTY) {
		t.Fatalf("want ErrNoTTY, got %v", err)
	}
	if te.out.Len() != 0 {
		t.Fatalf("stdout before the JSON: %q", te.out.String())
	}
	if !strings.Contains(te.errb.String(), "notes-helper 1.0.0") {
		t.Fatal("the review wasn't shown on stderr")
	}
}

// Approving a version again keeps its publish time, so a publisher key
// retired since then still counts for it.
func TestApprovingAgainKeepsThePublishTime(t *testing.T) {
	r := fixture.New(t.TempDir())
	r.AddEmber("notes-helper", "MIT")
	rel := r.AddRelease("notes-helper", "1.0.0", nil, fixture.TextPackage("notes-helper", "1.0.0"))
	r.Approve(rel, "text") // 30 minutes ago
	first := sig.FormatTime(r.Now.Add(-30 * time.Minute))
	// alice retires the key it was signed with, 10 minutes ago
	alice := r.Alice
	r.WriteJSON(registry.PublisherPath("alice"), registry.Publisher{Handle: "alice", DisplayName: "Alice",
		Keys:        []registry.PublisherKey{{KeyID: sig.KeyID(sig.Public(fixture.Key("alice-2"))), Alg: "ed25519", PublicKey: sig.EncodePublicKey(sig.Public(fixture.Key("alice-2")))}},
		RetiredKeys: []registry.PublisherKey{{KeyID: sig.KeyID(sig.Public(alice)), Alg: "ed25519", PublicKey: sig.EncodePublicKey(sig.Public(alice)), RetiredAt: sig.FormatTime(r.Now.Add(-10 * time.Minute))}},
		Identity:    registry.Identity{GitHub: &registry.GitHubIdentity{ID: r.AliceGitHubID, Login: "alice"}}})
	rep, err := check.Run(check.Options{RepoDir: r.Dir, Only: []string{"notes-helper@1.0.0"}, Packages: &fetch.Resolver{Dir: r.Packages, Offline: true}})
	if err != nil {
		t.Fatal(err)
	}
	v := rep.Version("notes-helper", "1.0.0")
	af, err := approvalFile(rep, v, "public", "maintainer", r.Approval, r.Now)
	if err != nil {
		t.Fatal(err)
	}
	if af.Countersign.ApprovedAt != first || af.Approvals[0].ApprovedAt != first {
		t.Fatalf("approved again at %s / %s, first approved %s", af.Countersign.ApprovedAt, af.Approvals[0].ApprovedAt, first)
	}
	// a first approval dated in the future isn't kept: approved now instead
	future := v.Approvals.Public[0]
	future.ApprovedAt = "2099-01-01T00:00:00Z"
	v.Approvals.Public = []registry.Approval{future}
	if af, err := approvalFile(rep, v, "public", "maintainer", r.Approval, r.Now.Add(-20*time.Minute)); err != nil || af.Approvals[0].ApprovedAt != sig.FormatTime(r.Now.Add(-20*time.Minute)) {
		t.Fatalf("kept a future time: %v %+v", err, af.Approvals)
	}
	// with no approval to keep, a retired key publishes nothing new
	v.Approvals = registry.ApprovalStatus{}
	if _, err := approvalFile(rep, v, "public", "maintainer", r.Approval, r.Now); err == nil || !strings.Contains(err.Error(), "was retired at") {
		t.Fatalf("a retired key approved now: %v", err)
	}
}

func TestFlagsStopAtDoubleDash(t *testing.T) {
	newFS := func() (*flag.FlagSet, *string, *bool) {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(&bytes.Buffer{})
		return fs, fs.String("reason", "", ""), fs.Bool("json", false, "")
	}
	for _, c := range []struct {
		args   []string
		pos    string
		reason string
		json   bool
	}{
		{[]string{"a", "--json", "b"}, "a b", "", true},
		{[]string{"a", "--", "--json", "-x"}, "a --json -x", "", false},
		{[]string{"--", "a", "--reason", "r"}, "a --reason r", "", false},
		{[]string{"--reason", "--", "a", "--json"}, "a", "--", true}, // -- as a flag's value
		{[]string{"--reason=x", "a", "--", "b"}, "a b", "x", false},
	} {
		fs, reason, js := newFS()
		pos, err := parse(fs, c.args)
		if err != nil || strings.Join(pos, " ") != c.pos || *reason != c.reason || *js != c.json {
			t.Errorf("%q: pos %q reason %q json %v err %v", c.args, pos, *reason, *js, err)
		}
	}
}

func TestRevokeRefusesAnUnreadableRemovalsList(t *testing.T) {
	r := unapproved(t)
	bad := []byte(`{"entries": [{"name": "old", "version": "*", "action": "blocked", "reason": "Kept.", "at": "2026-01-01T00:00:00Z"}], "entries": []}`)
	r.Write(registry.RemovedFileName, bad)
	te := newEnv()
	if code := te.run("revoke", "notes-helper", "1.0.0", "--repo", r.Dir, "--action", "yanked", "--reason", "Test."); code == 0 {
		t.Fatal("revoke rewrote a removals list it couldn't read")
	}
	if got, _ := os.ReadFile(filepath.Join(r.Dir, registry.RemovedFileName)); !bytes.Equal(got, bad) {
		t.Fatal("removed.json was changed")
	}
}

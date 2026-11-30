package cli

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/names"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/review"
	"github.com/metavert-io/hearthloom-embers/internal/semver"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// ErrNoTTY is returned when approve has no terminal to confirm at.
var ErrNoTTY = errors.New("approve needs a terminal to confirm at, and there is none: it reads the confirmation from /dev/tty only, never from a pipe or a flag")

func openTTY(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, ErrNoTTY
	}
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		f.Close()
		return nil, ErrNoTTY
	}
	return f, nil
}

func runApprove(e *Env, args []string) error {
	fs := newFlags(e, "approve", "approve <name> <version> [flags]", `
Prints the review of one version (what a pull request's check summary
shows), asks you to type the ember's name at the terminal, then writes
embers/<name>/<version>/approval.json with the v1 countersign and the v2
approval (reviewed=human). The approval key's base64 seed comes from the
APPROVAL_KEY environment variable only; it is never read from a file
argument and never printed. Run it through your secret store, e.g.
  <secret-store exec> APPROVAL_KEY -- hlreg approve <name> <version>`)
	repo := fs.String("repo", ".", "the registry repository")
	approver := fs.String("approver", "jon", "your maintainer handle (written as operator and approver)")
	audience := fs.String("audience", "public", "public (listed for anyone), or hosted (v2 only)")
	packages := fs.String("packages", "", "folder of <sha256>.zip packages (default <repo>/"+defaultPackages+")")
	offline := fs.Bool("offline", false, "never fetch; use only --packages")
	asJSON := fs.Bool("json", false, "print the approval written as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageErr("approve takes an ember name and a version")
	}
	name, version := pos[0], pos[1]
	if err := names.Valid(name); err != nil {
		return usageErr("%v", err)
	}
	if _, err := semver.Parse(version); err != nil {
		return usageErr("%v", err)
	}
	if err := names.Valid(*approver); err != nil {
		return usageErr("--approver: %v", err)
	}
	if *audience != "public" && *audience != "hosted" {
		return usageErr("--audience is public or hosted")
	}
	seed, err := secretFromEnv(e, "APPROVAL_KEY")
	if err != nil {
		return err
	}
	key, err := sig.ParseSeed(seed)
	seed = ""
	if err != nil {
		return fmt.Errorf("APPROVAL_KEY: %v", err)
	}
	rep, err := check.Run(check.Options{
		RepoDir: *repo, Only: []string{name + "@" + version},
		Packages: resolver(*repo, *packages, *offline, siteURLOf(*repo)),
	})
	if err != nil {
		return err
	}
	v := rep.Version(name, version)
	if v == nil {
		return fmt.Errorf("there's no release %s %s in %s", name, version, *repo)
	}
	if rep.Keys == nil {
		return registry.ErrNoKeys
	}
	keyID := sig.KeyID(sig.Public(key))
	if _, ok := registry.KeyByID(rep.Keys.Approval, keyID); !ok {
		return fmt.Errorf("the key in APPROVAL_KEY (%s) isn't an approval key in keys.json", keyID)
	}
	if *audience == "public" && keyID != rep.Head.Config.CounterSignKeyID {
		return fmt.Errorf("the key in APPROVAL_KEY (%s) isn't registry.json's counterSignKeyId (%s): older nodes couldn't check its v1 countersign", keyID, rep.Head.Config.CounterSignKeyID)
	}
	if blocking := blockingProblems(rep, v); len(blocking) > 0 {
		for _, p := range blocking {
			fmt.Fprintf(e.Stderr, "error: %s: %s\n", p.File, p.Message)
		}
		return fmt.Errorf("%s %s doesn't check, so it can't be approved", name, version)
	}
	if v.Package == nil {
		return fmt.Errorf("the package of %s %s couldn't be inspected: %s", name, version, v.PackageErr)
	}
	var b strings.Builder
	review.Version(&b, rep, v)
	for _, p := range rep.Warnings() {
		if strings.HasPrefix(p.File, "embers/"+name+"/") || p.File == registry.PublisherPath(v.Release.Publisher) {
			fmt.Fprintf(&b, "- warning: `%s`: %s\n", strings.ReplaceAll(p.File, "`", "'"), p.Message)
		}
	}
	reviewOut := e.Stdout
	if *asJSON {
		reviewOut = e.Stderr // stdout carries the JSON alone
	}
	fmt.Fprintln(reviewOut, b.String())

	tty, err := openTTY(e.TTYPath)
	if err != nil {
		return err
	}
	defer tty.Close()
	fmt.Fprintf(tty, "\nApprove %s %s (%s, sha256 %s…) for %s, as %s?\nType the ember's name to approve, anything else to stop: ",
		name, version, v.Package.Class, v.Release.ArtifactSHA256[:16], *audience, *approver)
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil && line == "" {
		return errors.New("no answer: nothing written")
	}
	if strings.TrimSpace(line) != name {
		fmt.Fprintln(tty, "Not approved; nothing written.")
		return errors.New("not approved")
	}

	af, err := approvalFile(rep, v, *audience, *approver, key, e.Now())
	if err != nil {
		return err
	}
	out, err := jsonx.Pretty(af)
	if err != nil {
		return err
	}
	dest := filepath.Join(*repo, filepath.FromSlash(registry.ApprovalPath(name, version)))
	if err := os.WriteFile(dest, out, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(tty, "Approved. Wrote %s — commit it with the pull request.\n", registry.ApprovalPath(name, version))
	if kept := af.Approvals[len(af.Approvals)-1].ApprovedAt; *audience == "public" && kept != sig.FormatTime(e.Now()) {
		fmt.Fprintf(tty, "It keeps the time it was first approved, %s: that is when it was published.\n", kept)
	}
	if *asJSON {
		return printJSON(e.Stdout, map[string]any{"file": registry.ApprovalPath(name, version), "approval": af})
	}
	return nil
}

// approvalFile builds a version's approval.json: its approvals for other
// audiences kept, this audience's replaced by one signed now with key.
//
// A version's publish time is its earliest public approval, and a retired
// publisher key counts only for what was published before it retired. So
// approving a version again (with a new counterSign key, say) keeps the
// time it was first approved: dated now, it could move the version past
// its key's retirement and unlist it. The result is checked against that
// rule before it is returned.
func approvalFile(rep *check.Report, v *check.Version, audience, approver string, key ed25519.PrivateKey, now time.Time) (registry.ApprovalFile, error) {
	at := sig.FormatTime(now)
	if audience == "public" {
		// only a time that reads and isn't in the future: one the check
		// refuses would be refused again
		if first, err := sig.ParseTime(v.PublishedAt()); err == nil && !first.After(now) {
			at = sig.FormatTime(first)
		}
	}
	af := registry.ApprovalFile{}
	if v.ApprovalFile != nil {
		af = *v.ApprovalFile
	}
	var kept []registry.Approval
	for _, a := range af.Approvals {
		if a.Audience != audience {
			kept = append(kept, a)
		}
	}
	keyID := sig.KeyID(sig.Public(key))
	rel := v.Release
	if audience == "public" {
		payload := sig.ApprovalV1Payload(rel.ArtifactSHA256, at, approver)
		af.Countersign = &registry.Countersign{Alg: sig.Alg, KeyID: keyID, Sig: sig.Sign(key, []byte(payload)), ApprovedAt: at, Operator: approver}
	}
	ap := registry.Approval{Alg: sig.Alg, KeyID: keyID, Class: v.Package.Class, Audience: audience, Reviewed: "human", ApprovedAt: at, Approver: approver}
	ap.Sig = sig.Sign(key, []byte(sig.ApprovalV2Payload(sig.V2{
		Name: rel.Name, Version: rel.Version, SHA256: rel.ArtifactSHA256, Publisher: rel.Publisher,
		PublisherKey: v.KeyFingerprint, Class: ap.Class, Audience: ap.Audience, Reviewed: ap.Reviewed,
		ApprovedAt: ap.ApprovedAt, Approver: ap.Approver,
	})))
	af.Approvals = append(kept, ap)
	if err := selfVerify(af, rel, v.KeyFingerprint, sig.Public(key)); err != nil {
		return af, fmt.Errorf("the signatures just made don't verify (%v): nothing written", err)
	}
	if audience == "public" {
		if k, _, retired, _, _ := registry.PublisherKeyFor(rep.Head.Publishers[rel.Publisher], rel.Signature.KeyID); retired {
			published, err := sig.ParseTime(at)
			if err != nil {
				return af, err
			}
			if why := registry.RetiredBefore(k, published); why != "" {
				return af, fmt.Errorf("%s: nothing written", why)
			}
		}
	}
	return af, nil
}

// blockingProblems are the errors that stop an approval: anything about
// this version's release or package, its ember or publisher record, or
// the registry's own files. An approval of it that doesn't verify is
// what this run replaces, so it doesn't count.
func blockingProblems(rep *check.Report, v *check.Version) []registryProblem {
	var out []registryProblem
	for _, p := range rep.Errors() {
		switch p.File {
		case registry.ReleasePath(v.Name, v.Version), registry.EmberPath(v.Name),
			registry.PublisherPath(v.Release.Publisher), registry.ConfigFile, registry.KeysFile:
			out = append(out, registryProblem{p.File, p.Message})
		}
	}
	return out
}

type registryProblem struct{ File, Message string }

func selfVerify(af registry.ApprovalFile, rel registry.Release, pubKeyFP string, pub ed25519.PublicKey) error {
	if cs := af.Countersign; cs != nil && cs.KeyID == sig.KeyID(pub) {
		if err := sig.VerifyKey(pub, []byte(sig.ApprovalV1Payload(rel.ArtifactSHA256, cs.ApprovedAt, cs.Operator)), cs.Sig); err != nil {
			return err
		}
	}
	for _, a := range af.Approvals {
		if a.KeyID != sig.KeyID(pub) {
			continue
		}
		p := sig.ApprovalV2Payload(sig.V2{Name: rel.Name, Version: rel.Version, SHA256: rel.ArtifactSHA256, Publisher: rel.Publisher,
			PublisherKey: pubKeyFP, Class: a.Class, Audience: a.Audience, Reviewed: a.Reviewed, ApprovedAt: a.ApprovedAt, Approver: a.Approver})
		if err := sig.VerifyKey(pub, []byte(p), a.Sig); err != nil {
			return err
		}
	}
	return nil
}

// siteURLOf reads registry.json's url, or "".
func siteURLOf(repo string) string {
	raw, err := os.ReadFile(filepath.Join(repo, registry.ConfigFile))
	if err != nil {
		return ""
	}
	var c registry.Config
	if jsonx.Lenient(raw, &c) != nil {
		return ""
	}
	return c.URL
}

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/names"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/semver"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
	"github.com/metavert-io/hearthloom-embers/internal/site"
)

func runSnapshot(e *Env, args []string) error {
	fs := newFlags(e, "snapshot", "snapshot --site <dir> [flags]", `
Signs registry/v1/snapshot.json for a built site: the sha256 of every
read-API file, keyed by the path a node asks for, a version that only
rises (the unix seconds of issuedAt, past --previous), and an expiry.
The snapshot key's base64 seed comes from the SNAPSHOT_KEY environment
variable only.`)
	siteDir := fs.String("site", "", "the built site (required)")
	expires := fs.String("expires", "7d", "how long the snapshot stays valid")
	previous := fs.String("previous", "", "the snapshot.json currently served, if you have it: the new version goes past its")
	asJSON := fs.Bool("json", false, "print the payload as JSON")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *siteDir == "" {
		return usageErr("--site is required")
	}
	ttl, err := parseDuration(*expires)
	if err != nil {
		return usageErr("%v", err)
	}
	var prev int64
	if *previous != "" {
		raw, err := os.ReadFile(*previous)
		if err == nil {
			var p registry.SnapshotPayload
			if sig.PeekPayload(raw, &p) == nil {
				prev = p.Version
			} else {
				fmt.Fprintf(e.Stderr, "note: %s isn't a snapshot; ignoring it\n", *previous)
			}
		} else {
			fmt.Fprintf(e.Stderr, "note: no previous snapshot at %s\n", *previous)
		}
	}
	seed, err := secretFromEnv(e, "SNAPSHOT_KEY")
	if err != nil {
		return err
	}
	key, err := sig.ParseSeed(seed)
	if err != nil {
		return fmt.Errorf("SNAPSHOT_KEY: %v", err)
	}
	sp, err := site.Snapshot(site.SnapshotOptions{SiteDir: *siteDir, Key: key, Expires: ttl, Previous: prev, Now: e.Now()})
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(e.Stdout, sp)
	}
	fmt.Fprintf(e.Stdout, "signed snapshot.json: version %d, %d files, expires %s\n", sp.Version, len(sp.Files), sp.Expires)
	return nil
}

func runRevoke(e *Env, args []string) error {
	fs := newFlags(e, "revoke", "revoke <name> <version|*> --action yanked|blocked --reason \"…\" [flags]", `
Adds a removal to removed.json (the public removals list). yanked: nodes
don't install or update to it. blocked: also switched off where installed,
and no longer listed at all. Sign the change with hlreg revocations sign.`)
	repo := fs.String("repo", ".", "the registry repository")
	action := fs.String("action", "", "yanked or blocked (required)")
	reason := fs.String("reason", "", "why, in a sentence (required; public)")
	sha := fs.String("sha256", "", "narrow the removal to the package with this sha256")
	asJSON := fs.Bool("json", false, "print the entry as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageErr("revoke takes an ember name and a version (or *)")
	}
	name, version := pos[0], pos[1]
	if err := names.Valid(name); err != nil {
		return usageErr("%v", err)
	}
	if version != "*" {
		if _, err := semver.Parse(version); err != nil {
			return usageErr("%v", err)
		}
	}
	if *action != "yanked" && *action != "blocked" {
		return usageErr("--action is yanked or blocked")
	}
	if *reason == "" || !sig.LineSafe(*reason) {
		return usageErr("--reason is required: one line, public")
	}
	if *sha != "" && !sig.IsSHA256Hex(*sha) {
		return usageErr("--sha256 must be 64 lowercase hex digits")
	}
	tree, err := registry.TreeFromDir(*repo)
	if err != nil {
		return err
	}
	r := registry.Parse(tree)
	r.ValidateRemoved()
	for _, p := range r.Problems {
		// rewriting a removals list that didn't read would drop every entry it holds
		if !p.Warning && p.File == registry.RemovedFileName {
			return fmt.Errorf("%s: %s (fix it first: nothing written)", p.File, p.Message)
		}
	}
	e2, ok := r.Embers[name]
	if !ok {
		return fmt.Errorf("there's no ember %q", name)
	}
	if version != "*" && e2.Versions[version] == nil {
		return fmt.Errorf("%s has no version %s", name, version)
	}
	entry := registry.Removal{Name: name, Version: version, SHA256: *sha, Action: *action, Reason: *reason, At: sig.FormatTime(e.Now())}
	for _, x := range r.Removed.Entries {
		if x.Name == name && x.Version == version && x.SHA256 == *sha {
			return fmt.Errorf("%s %s is already in removed.json (%s); edit the entry instead", name, version, x.Action)
		}
	}
	r.Removed.Entries = append(r.Removed.Entries, entry)
	sort.SliceStable(r.Removed.Entries, func(i, j int) bool {
		a, b := r.Removed.Entries[i], r.Removed.Entries[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	out, err := jsonx.Pretty(r.Removed)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*repo, registry.RemovedFileName), out, 0o644); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(e.Stdout, entry)
	}
	fmt.Fprintf(e.Stdout, "added to removed.json: %s %s %s — now run hlreg revocations sign\n", *action, name, version)
	return nil
}

func runRevocations(e *Env, args []string) error {
	if len(args) == 0 || args[0] != "sign" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			fmt.Fprintln(e.Stderr, "Usage: hlreg revocations sign [--repo .] [--json]")
			return nil
		}
		return usageErr("revocations takes sign")
	}
	fs := newFlags(e, "revocations sign", "revocations sign [flags]", `
Writes registry/revocations.json: every entry of removed.json and every
publisher's revoked keys, signed by the approval key, with version one
more than the file it replaces. The approval key's base64 seed comes from
the APPROVAL_KEY environment variable only.`)
	repo := fs.String("repo", ".", "the registry repository")
	asJSON := fs.Bool("json", false, "print the payload as JSON")
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	tree, err := registry.TreeFromDir(*repo)
	if err != nil {
		return err
	}
	r := registry.Parse(tree)
	r.ValidateConfig()
	r.ValidatePublishers()
	r.ValidateRemoved()
	for _, p := range r.Problems {
		if !p.Warning && (p.File == registry.RemovedFileName || p.File == registry.ConfigFile || len(p.File) > 11 && p.File[:11] == "publishers/") {
			return fmt.Errorf("%s: %s", p.File, p.Message)
		}
	}
	kp, err := registry.OpenKeys(r.KeysRaw, r.Config.RootKeys, r.Config.URL)
	if err != nil {
		return err
	}
	seed, err := secretFromEnv(e, "APPROVAL_KEY")
	if err != nil {
		return err
	}
	key, err := sig.ParseSeed(seed)
	if err != nil {
		return fmt.Errorf("APPROVAL_KEY: %v", err)
	}
	if _, ok := registry.KeyByID(kp.Approval, sig.KeyID(sig.Public(key))); !ok {
		return fmt.Errorf("the key in APPROVAL_KEY (%s) isn't an approval key in keys.json", sig.KeyID(sig.Public(key)))
	}
	version := int64(1)
	if r.RevocationsRaw != nil {
		var prev registry.RevocationsPayload
		if err := sig.PeekPayload(r.RevocationsRaw, &prev); err != nil {
			return fmt.Errorf("the existing %s doesn't read: %v", registry.RevocationsFile, err)
		}
		version = prev.Version + 1
	}
	entries, revoked := r.ExpectedRevocations()
	if entries == nil {
		entries = []registry.Removal{}
	}
	if revoked == nil {
		revoked = []registry.RevokedKey{}
	}
	rp := registry.RevocationsPayload{Type: sig.TypeRevocations, Registry: r.Config.URL, Version: version,
		IssuedAt: sig.FormatTime(e.Now()), Entries: entries, RevokedKeys: revoked}
	payload, err := jsonx.Compact(rp)
	if err != nil {
		return err
	}
	out, err := sig.SealEnvelope(sig.TypeRevocations, string(payload), key).Marshal()
	if err != nil {
		return err
	}
	dest := filepath.Join(*repo, filepath.FromSlash(registry.RevocationsFile))
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dest, out, 0o644); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(e.Stdout, rp)
	}
	fmt.Fprintf(e.Stdout, "wrote %s (version %d): %d removal(s), %d revoked key(s)\n", registry.RevocationsFile, version, len(entries), len(revoked))
	return nil
}

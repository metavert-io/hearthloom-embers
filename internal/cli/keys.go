package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	iofs "io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

type keyInfo struct {
	Role        string `json:"role,omitempty"`
	PublicKey   string `json:"publicKey"`
	KeyID       string `json:"keyId"`
	Fingerprint string `json:"fingerprint"`
}

func infoOf(role string, pub ed25519.PublicKey) keyInfo {
	return keyInfo{Role: role, PublicKey: sig.EncodePublicKey(pub), KeyID: sig.KeyID(pub), Fingerprint: sig.Fingerprint(pub)}
}

func (k keyInfo) text() string {
	return fmt.Sprintf("public key:  %s\nkey id:      %s\nfingerprint: %s\n", k.PublicKey, k.KeyID, k.Fingerprint)
}

func runKeys(e *Env, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "root-init":
		return runKeysRootInit(e, args)
	case "new":
		return runKeysNew(e, args)
	case "sign":
		return runKeysSign(e, args)
	case "-h", "--help", "help":
		fmt.Fprintln(e.Stderr, "Usage: hlreg keys root-init|new|sign [flags]   (hlreg keys <sub> -h for flags)")
		return nil
	}
	return usageErr("keys takes root-init, new or sign")
}

func runKeysRootInit(e *Env, args []string) error {
	fs := newFlags(e, "keys root-init", "keys root-init --out <path> [--json]", `
Makes the registry's root key. Its base64 seed is written to --out (mode
0600; an existing file is never overwritten) and nothing else; only the
public key, key id and fingerprint are printed. Keep the root offline, in
two places. Nodes pin its fingerprint.`)
	out := fs.String("out", "", "where to write the root key's seed (required)")
	asJSON := fs.Bool("json", false, "print the public key as JSON")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return usageErr("--out is required")
	}
	seed, err := sig.NewSeed()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, iofs.ErrExist) {
		return fmt.Errorf("%s exists: refusing to overwrite a key", *out)
	}
	if err != nil {
		return err
	}
	_, werr := f.WriteString(sig.EncodeSeed(seed) + "\n")
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(*out)
		return fmt.Errorf("couldn't write %s", *out)
	}
	info := infoOf("root", sig.Public(ed25519.NewKeyFromSeed(seed)))
	if *asJSON {
		return printJSON(e.Stdout, info)
	}
	fmt.Fprintf(e.Stdout, "root key written to %s (mode 0600)\n%s", *out, info.text())
	return nil
}

func runKeysNew(e *Env, args []string) error {
	fs := newFlags(e, "keys new", "keys new --role approval|snapshot [--json] | <secret store> set NAME", `
Makes an approval or snapshot key. Its base64 seed goes to stdout, and
only when stdout is NOT a terminal, so it can be piped straight into a
secret store (for example `+"`gh secret set SNAPSHOT_KEY`"+`). The public key,
key id and fingerprint go to stderr.`)
	role := fs.String("role", "", "approval or snapshot (required)")
	asJSON := fs.Bool("json", false, "write the public key to stderr as JSON")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *role != "approval" && *role != "snapshot" {
		return usageErr("--role is approval or snapshot")
	}
	if e.StdoutIsTerminal() {
		return errors.New("stdout is a terminal: pipe this into a secret store instead (the seed is never shown on screen)")
	}
	seed, err := sig.NewSeed()
	if err != nil {
		return err
	}
	if _, err := fmt.Fprint(e.Stdout, sig.EncodeSeed(seed)); err != nil {
		return err
	}
	info := infoOf(*role, sig.Public(ed25519.NewKeyFromSeed(seed)))
	if *asJSON {
		return printJSON(e.Stderr, info)
	}
	fmt.Fprintf(e.Stderr, "%s key made; its seed went to stdout.\n%s", *role, info.text())
	return nil
}

func readRootKey(path string) (ed25519.PrivateKey, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s isn't a plain file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others (mode %o): chmod 600 it first", path, st.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := sig.ParseSeed(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return k, nil
}

func entries(pubs []string) ([]registry.KeyEntry, error) {
	var out []registry.KeyEntry
	seen := map[string]bool{}
	for _, p := range pubs {
		pk, err := sig.ParsePublicKey(p)
		if err != nil {
			return nil, err
		}
		id := sig.KeyID(pk)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, registry.KeyEntry{KeyID: id, PublicKey: sig.EncodePublicKey(pk)})
	}
	return out, nil
}

func runKeysSign(e *Env, args []string) error {
	fs := newFlags(e, "keys sign", "keys sign --root <path>... --approval <pubkey>... --snapshot <pubkey>... [flags]", `
Writes registry/keys.json: the root, approval and snapshot public keys,
signed by every --root key, with version one more than the file it
replaces. registry.json's rootKeys are set to the roots it lists, and its
counterSignKeyId to the first approval key unless it already names one.
To rotate the root, pass the old and new root files and --drop-root the
old one's key id: the new file lists only the new root, signed by both.`)
	repo := fs.String("repo", ".", "the registry repository")
	var roots, approval, snapshot, drop multi
	fs.Var(&roots, "root", "a root key's seed file (repeatable)")
	fs.Var(&approval, "approval", "an approval public key, base64 (repeatable)")
	fs.Var(&snapshot, "snapshot", "a snapshot public key, base64 (repeatable)")
	fs.Var(&drop, "drop-root", "key id of a root that signs this file but isn't listed in it (repeatable)")
	expires := fs.String("expires", "365d", "how long keys.json stays valid")
	asJSON := fs.Bool("json", false, "print the payload as JSON")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if len(roots) == 0 || len(approval) == 0 || len(snapshot) == 0 {
		return usageErr("--root, --approval and --snapshot are each needed at least once")
	}
	ttl, err := parseDuration(*expires)
	if err != nil {
		return usageErr("%v", err)
	}
	cfgPath := filepath.Join(*repo, registry.ConfigFile)
	cfgRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg registry.Config
	if err := jsonx.Strict(cfgRaw, &cfg); err != nil {
		return fmt.Errorf("%s: %v", registry.ConfigFile, err)
	}
	var signers []ed25519.PrivateKey
	var rootPubs []string
	dropped := map[string]bool{}
	for _, d := range drop {
		dropped[d] = true
	}
	for _, p := range roots {
		k, err := readRootKey(p)
		if err != nil {
			return err
		}
		signers = append(signers, k)
		pub := sig.Public(k)
		if !dropped[sig.KeyID(pub)] {
			rootPubs = append(rootPubs, sig.EncodePublicKey(pub))
		}
	}
	rootEntries, err := entries(rootPubs)
	if err != nil {
		return err
	}
	if len(rootEntries) == 0 {
		return usageErr("every root was dropped: keys.json must list at least one")
	}
	appr, err := entries(approval)
	if err != nil {
		return fmt.Errorf("--approval: %v", err)
	}
	snap, err := entries(snapshot)
	if err != nil {
		return fmt.Errorf("--snapshot: %v", err)
	}
	keysPath := filepath.Join(*repo, filepath.FromSlash(registry.KeysFile))
	version := int64(1)
	if old, err := os.ReadFile(keysPath); err == nil {
		var prev registry.KeysPayload
		if err := sig.PeekPayload(old, &prev); err != nil {
			return fmt.Errorf("the existing %s doesn't read: %v", registry.KeysFile, err)
		}
		version = prev.Version + 1
	}
	now := e.Now().UTC()
	kp := registry.KeysPayload{
		Type: sig.TypeKeys, Registry: cfg.URL, Version: version,
		IssuedAt: sig.FormatTime(now), Expires: sig.FormatTime(now.Add(ttl)),
		Root: rootEntries, Approval: appr, Snapshot: snap,
	}
	payload, err := jsonx.Compact(kp)
	if err != nil {
		return err
	}
	env := sig.SealEnvelope(sig.TypeKeys, string(payload), signers...)
	out, err := env.Marshal()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keysPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(keysPath, out, 0o644); err != nil {
		return err
	}
	cfg.RootKeys = rootEntries
	found := false
	for _, a := range appr {
		if a.KeyID == cfg.CounterSignKeyID {
			found = true
		}
	}
	if !found {
		cfg.CounterSignKeyID = appr[0].KeyID
	}
	cfgOut, err := jsonx.Pretty(cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(cfgPath, cfgOut, 0o644); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(e.Stdout, kp)
	}
	var fps []string
	for _, r := range rootEntries {
		pk, _ := sig.ParsePublicKey(r.PublicKey)
		fps = append(fps, sig.Fingerprint(pk))
	}
	sort.Strings(fps)
	fmt.Fprintf(e.Stdout, "wrote %s (version %d, expires %s), signed by %d root key(s)\nroot fingerprint(s) for nodes to pin: %s\ncounterSignKeyId: %s\n",
		registry.KeysFile, version, kp.Expires, len(signers), strings.Join(fps, ", "), cfg.CounterSignKeyID)
	return nil
}

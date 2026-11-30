// Package fixture builds throwaway registries for tests: deterministic
// TEST-ONLY keys, small ember packages, signed releases and approvals.
// Nothing here is a real key or a real approval.
package fixture

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// URL is the fixture registry's address.
const URL = "https://registry.example"

// Key derives a TEST-ONLY key from a label.
func Key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("hlreg TEST ONLY key: " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Entry is a key as keys.json lists it.
func Entry(k ed25519.PrivateKey) registry.KeyEntry {
	pub := sig.Public(k)
	return registry.KeyEntry{KeyID: sig.KeyID(pub), PublicKey: sig.EncodePublicKey(pub)}
}

// ZipFile is one file of a test package.
type ZipFile struct {
	Name string
	Body string
	Mode os.FileMode // 0 = 0644
}

// Zip makes a package zip.
func Zip(files ...ZipFile) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.Name, Method: zip.Deflate}
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}
		h.SetMode(mode)
		h.Modified = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
		wr, err := w.CreateHeader(h)
		if err != nil {
			panic(err)
		}
		if _, err := wr.Write([]byte(f.Body)); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// Recipe is a recipe a node can read.
const Recipe = `---recipe
summary: Lists what changed in a folder since a date.
needs: read
field: since | Since | date
report: a short list, newest first
---
List what changed since {{since}}.
`

// Skill is a skill's SKILL.md.
const Skill = `---
name: tidy-notes
description: Keeps meeting notes short and dated.
---
Write each note with its date first, then three lines at most.
`

// TextPackage is a knowledge-only ember: a recipe and a skill.
func TextPackage(name, version string) []byte {
	m := `{"protocol": 1, "name": "` + name + `", "version": "` + version + `", "publisher": "alice", "description": "Notes help.", "scopes": [], "contributes": {"recipes": [{"path": "recipes/what-changed.md"}], "skills": [{"path": "skills/tidy-notes"}]}}`
	return Zip(
		ZipFile{Name: "hearthember.json", Body: m},
		ZipFile{Name: "recipes/what-changed.md", Body: Recipe},
		ZipFile{Name: "skills/tidy-notes/SKILL.md", Body: Skill},
	)
}

// CodePackage is an ember with a program.
func CodePackage(name, version string, scopes string) []byte {
	m := `{"protocol": 1, "name": "` + name + `", "version": "` + version + `", "publisher": "alice", "scopes": [` + scopes + `], "launch": {"darwin": "bin/` + name + `"}}`
	return Zip(
		ZipFile{Name: "hearthember.json", Body: m},
		ZipFile{Name: "bin/" + name, Body: "#!/bin/sh\necho hi\n", Mode: 0o755},
	)
}

// Registry is a fixture on disk.
type Registry struct {
	Dir, Packages     string
	Root, Approval    ed25519.PrivateKey
	Snapshot, Alice   ed25519.PrivateKey
	Config            registry.Config
	AliceGitHubID     int64
	MaintainerID      int64
	Now               time.Time
	PublishedVersions []string
}

// New writes a registry with publisher alice and signed keys.json.
func New(dir string) *Registry {
	r := &Registry{
		Dir: dir, Packages: filepath.Join(dir, ".cache", "packages"),
		Root: Key("root"), Approval: Key("approval"), Snapshot: Key("snapshot"), Alice: Key("alice"),
		AliceGitHubID: 1001, MaintainerID: 42,
		Now: time.Now().UTC().Truncate(time.Second),
	}
	r.Config = registry.Config{
		Registry: "test-registry", URL: URL, Source: "https://code.example/registry",
		Project: "https://code.example/hearthloom", Hosted: "https://hosted.example",
		RootKeys: []registry.KeyEntry{Entry(r.Root)}, CounterSignKeyID: Entry(r.Approval).KeyID,
		CodePublishers: []string{"alice"},
		Maintainers:    []registry.GitHubAccount{{ID: r.MaintainerID, Login: "maintainer"}},
	}
	r.WriteJSON(registry.ConfigFile, r.Config)
	r.WriteJSON(registry.RemovedFileName, registry.RemovedFile{Entries: []registry.Removal{}})
	alice := r.Alice
	r.WriteJSON(registry.PublisherPath("alice"), registry.Publisher{
		Handle: "alice", DisplayName: "Alice",
		Keys:     []registry.PublisherKey{{KeyID: sig.KeyID(sig.Public(alice)), Alg: "ed25519", PublicKey: sig.EncodePublicKey(sig.Public(alice))}},
		Identity: registry.Identity{GitHub: &registry.GitHubIdentity{ID: r.AliceGitHubID, Login: "alice"}},
	})
	r.SignKeys()
	return r
}

// SignKeysWith writes registry/keys.json at a version, listing roots and
// retired roots, signed by the given keys.
func (r *Registry) SignKeysWith(version int64, roots, retired []registry.KeyEntry, signers ...ed25519.PrivateKey) {
	kp := registry.KeysPayload{
		Type: sig.TypeKeys, Registry: URL, Version: version,
		IssuedAt: sig.FormatTime(r.Now.Add(-time.Hour)), Expires: sig.FormatTime(r.Now.Add(365 * 24 * time.Hour)),
		Root: roots, RetiredRoot: retired, Approval: []registry.KeyEntry{Entry(r.Approval)},
		Snapshot: []registry.KeyEntry{Entry(r.Snapshot)},
	}
	payload, _ := jsonx.Compact(kp)
	out, _ := sig.SealEnvelope(sig.TypeKeys, string(payload), signers...).Marshal()
	r.Write(registry.KeysFile, out)
}

// SignKeys writes registry/keys.json signed by the root.
func (r *Registry) SignKeys() {
	kp := registry.KeysPayload{
		Type: sig.TypeKeys, Registry: URL, Version: 1,
		IssuedAt: sig.FormatTime(r.Now.Add(-24 * time.Hour)), Expires: sig.FormatTime(r.Now.Add(365 * 24 * time.Hour)),
		Root: []registry.KeyEntry{Entry(r.Root)}, Approval: []registry.KeyEntry{Entry(r.Approval)},
		Snapshot: []registry.KeyEntry{Entry(r.Snapshot)},
	}
	payload, _ := jsonx.Compact(kp)
	out, _ := sig.SealEnvelope(sig.TypeKeys, string(payload), r.Root).Marshal()
	r.Write(registry.KeysFile, out)
}

// SignRevocations writes registry/revocations.json for removed.json.
func (r *Registry) SignRevocations(entries []registry.Removal) {
	if entries == nil {
		entries = []registry.Removal{}
	}
	r.WriteJSON(registry.RemovedFileName, registry.RemovedFile{Entries: entries})
	rp := registry.RevocationsPayload{Type: sig.TypeRevocations, Registry: URL, Version: 1,
		IssuedAt: sig.FormatTime(r.Now), Entries: entries, RevokedKeys: []registry.RevokedKey{}}
	payload, _ := jsonx.Compact(rp)
	out, _ := sig.SealEnvelope(sig.TypeRevocations, string(payload), r.Approval).Marshal()
	r.Write(registry.RevocationsFile, out)
}

// Write writes a file in the registry.
func (r *Registry) Write(rel string, b []byte) {
	p := filepath.Join(r.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		panic(err)
	}
}

// WriteJSON writes a JSON file in the registry.
func (r *Registry) WriteJSON(rel string, v any) {
	b, err := jsonx.Pretty(v)
	if err != nil {
		panic(err)
	}
	r.Write(rel, b)
}

// AddEmber writes ember.json.
func (r *Registry) AddEmber(name, license string) {
	r.WriteJSON(registry.EmberPath(name), registry.Ember{
		Name: name, DisplayName: name, Description: "A test ember called " + name + ".",
		Publisher: "alice", Homepage: "https://code.example/" + name, License: license,
	})
}

// AddRelease stores a package and writes its release.json, signed by
// alice. It returns the release.
func (r *Registry) AddRelease(name, version string, scopes []string, pkg []byte) registry.Release {
	sha := sig.SHA256Hex(pkg)
	if err := os.MkdirAll(r.Packages, 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(r.Packages, sha+".zip"), pkg, 0o644); err != nil {
		panic(err)
	}
	if scopes == nil {
		scopes = []string{}
	}
	rel := registry.Release{
		Name: name, Version: version, Protocol: 1, Scopes: scopes, Publisher: "alice",
		ArtifactSHA256: sha, ArtifactSize: int64(len(pkg)),
		Signature: registry.Signature{Alg: "ed25519", KeyID: sig.KeyID(sig.Public(r.Alice))},
		Source:    registry.Source{Repository: "https://code.example/" + name, Commit: "0123456789abcdef0123456789abcdef01234567", URL: "https://code.example/" + name + "/" + version + ".zip"},
	}
	rel.Signature.Sig = sig.Sign(r.Alice, []byte(sig.ReleasePayload(name, version, 1, scopes, sha, "alice")))
	r.WriteJSON(registry.ReleasePath(name, version), rel)
	return rel
}

// Approve writes approval.json for a release (v1 + v2 public), as
// `hlreg approve` would, with the TEST-ONLY approval key.
func (r *Registry) Approve(rel registry.Release, class string) {
	at := sig.FormatTime(r.Now.Add(-30 * time.Minute))
	k := r.Approval
	id := sig.KeyID(sig.Public(k))
	af := registry.ApprovalFile{
		Countersign: &registry.Countersign{Alg: "ed25519", KeyID: id, ApprovedAt: at, Operator: "maintainer",
			Sig: sig.Sign(k, []byte(sig.ApprovalV1Payload(rel.ArtifactSHA256, at, "maintainer")))},
	}
	ap := registry.Approval{Alg: "ed25519", KeyID: id, Class: class, Audience: "public", Reviewed: "human", ApprovedAt: at, Approver: "maintainer"}
	ap.Sig = sig.Sign(k, []byte(sig.ApprovalV2Payload(sig.V2{
		Name: rel.Name, Version: rel.Version, SHA256: rel.ArtifactSHA256, Publisher: rel.Publisher,
		PublisherKey: sig.Fingerprint(sig.Public(r.Alice)), Class: class, Audience: "public", Reviewed: "human",
		ApprovedAt: at, Approver: "maintainer",
	})))
	af.Approvals = []registry.Approval{ap}
	r.WriteJSON(registry.ApprovalPath(rel.Name, rel.Version), af)
}

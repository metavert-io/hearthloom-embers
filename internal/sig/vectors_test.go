package sig_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/metavert-io/hearthloom-embers/internal/fixture"
	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// The vectors in testdata/vectors are fixed: any implementation of the
// protocol (the Rust client included) can check itself against them.
// `go test ./internal/sig -update` writes them again; a diff in review
// means a signed format changed, which must never happen.
var update = flag.Bool("update", false, "rewrite testdata/vectors")

const vectorDir = "../../testdata/vectors"

const testOnly = "TEST ONLY: deterministic keys made from a label; never use them for anything real."

type keyVector struct {
	Label       string `json:"label"`
	Seed        string `json:"seed,omitempty"`
	PublicKey   string `json:"publicKey"`
	KeyID       string `json:"keyId"`
	Fingerprint string `json:"fingerprint"`
}

type releaseVector struct {
	Label     string   `json:"label"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Protocol  int      `json:"protocol"`
	Scopes    []string `json:"scopes"`
	SHA256    string   `json:"sha256"`
	Publisher string   `json:"publisher"`
	Payload   string   `json:"payload"`
	Seed      string   `json:"seed,omitempty"`
	PublicKey string   `json:"publicKey"`
	Sig       string   `json:"sig"`
}

type approvalV1Vector struct {
	Label      string `json:"label"`
	SHA256     string `json:"sha256"`
	ApprovedAt string `json:"approvedAt"`
	Operator   string `json:"operator"`
	Payload    string `json:"payload"`
	Seed       string `json:"seed"`
	PublicKey  string `json:"publicKey"`
	Sig        string `json:"sig"`
}

type approvalV2Vector struct {
	Label     string `json:"label"`
	Fields    sig.V2 `json:"fields"`
	Payload   string `json:"payload"`
	Seed      string `json:"seed"`
	PublicKey string `json:"publicKey"`
	Sig       string `json:"sig"`
}

type envelopeVector struct {
	Label       string `json:"label"`
	Type        string `json:"type"`
	Payload     string `json:"payload"`
	SignedBytes string `json:"signedBytes"`
	Seed        string `json:"seed"`
	KeyID       string `json:"keyId"`
	Sig         string `json:"sig"`
	File        string `json:"file"`
}

type vectorFile[T any] struct {
	Note  string `json:"note"`
	Cases []T    `json:"cases"`
}

func seedOf(k ed25519.PrivateKey) string { return sig.EncodeSeed(k.Seed()) }

// jon's published key (public key only) and his published signatures over
// hpresence 0.7.2 and htesla 0.2.2: real data, verifiable by anyone.
const jonPublic = "rxjk3KtJ08wf/BXikz8gGZaXqoo7mbKvcnVM4PWm/JE="

func build() (keys vectorFile[keyVector], rel vectorFile[releaseVector], a1 vectorFile[approvalV1Vector], a2 vectorFile[approvalV2Vector], env vectorFile[envelopeVector]) {
	root, appr, snap, pub := fixture.Key("root"), fixture.Key("approval"), fixture.Key("snapshot"), fixture.Key("alice")
	keys.Note = testOnly + " The last case is a real publisher's public key."
	for _, kv := range []struct {
		label string
		k     ed25519.PrivateKey
	}{{"TEST ONLY root", root}, {"TEST ONLY approval", appr}, {"TEST ONLY snapshot", snap}, {"TEST ONLY publisher alice", pub}} {
		p := sig.Public(kv.k)
		keys.Cases = append(keys.Cases, keyVector{kv.label, seedOf(kv.k), sig.EncodePublicKey(p), sig.KeyID(p), sig.Fingerprint(p)})
	}
	jp, _ := sig.ParsePublicKey(jonPublic)
	keys.Cases = append(keys.Cases, keyVector{Label: "publisher jon (real; public key only)", PublicKey: jonPublic, KeyID: sig.KeyID(jp), Fingerprint: sig.Fingerprint(jp)})

	rel.Note = "hearth-ember-release.v1. Scopes are sorted before joining. " + testOnly + " The hpresence and htesla cases are real published signatures."
	sha := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, c := range []struct {
		label  string
		scopes []string
	}{{"text ember, no scopes", []string{}}, {"scopes given unsorted", []string{"notify", "ingest", "read"}}} {
		payload := sig.ReleasePayload("test-ember", "1.2.0", 1, c.scopes, sha, "alice")
		rel.Cases = append(rel.Cases, releaseVector{Label: c.label, Name: "test-ember", Version: "1.2.0", Protocol: 1, Scopes: c.scopes,
			SHA256: sha, Publisher: "alice", Payload: payload, Seed: seedOf(pub), PublicKey: sig.EncodePublicKey(sig.Public(pub)),
			Sig: sig.Sign(pub, []byte(payload))})
	}
	for _, c := range []struct {
		name, version, sha, sig string
		scopes                  []string
	}{
		{"hpresence", "0.7.2", "3b3483e1ecd186e852cc233e096d2eb9a2f0786c467c017a735160b7356ef3d3", "vFfSuJbyU3fs0ky+irPtGPG5szEVA0o+jgyVvrZokhvFAGmyy4qlHb9wButmvEWXC4cBZIYR2OICFwvDVc2yDw==", []string{"ingest"}},
		{"htesla", "0.2.2", "1a62c37cfa942d9f3eb26c6e05fd3ff858b69d0e62eddb102d57696bb0955df1", "DIFag9qfOs8BsUyJ/cAou7ry816sU5jJrJHZVukyA9BtYxSGcmJNN7Nm0A8LmeA9AY3UxIz0wFloe/0Ab4zkAQ==", []string{"ingest", "notify"}},
	} {
		rel.Cases = append(rel.Cases, releaseVector{Label: "real: " + c.name + " " + c.version, Name: c.name, Version: c.version, Protocol: 1,
			Scopes: c.scopes, SHA256: c.sha, Publisher: "jon", Payload: sig.ReleasePayload(c.name, c.version, 1, c.scopes, c.sha, "jon"),
			PublicKey: jonPublic, Sig: c.sig})
	}

	a1.Note = "hearth-ember-approval.v1 (the v1 countersign). " + testOnly
	p1 := sig.ApprovalV1Payload(sha, "2026-12-01T10:00:00Z", "maintainer")
	a1.Cases = append(a1.Cases, approvalV1Vector{"countersign", sha, "2026-12-01T10:00:00Z", "maintainer", p1, seedOf(appr), sig.EncodePublicKey(sig.Public(appr)), sig.Sign(appr, []byte(p1))})

	a2.Note = "hearth-ember-approval.v2. publisherKey is the fingerprint of the key the release is signed with. " + testOnly
	for _, f := range []sig.V2{
		{Name: "test-ember", Version: "1.2.0", SHA256: sha, Publisher: "alice", PublisherKey: sig.Fingerprint(sig.Public(pub)), Class: "text", Audience: "public", Reviewed: "human", ApprovedAt: "2026-12-01T10:00:00Z", Approver: "maintainer"},
		{Name: "test-ember", Version: "1.2.0", SHA256: sha, Publisher: "alice", PublisherKey: sig.Fingerprint(sig.Public(pub)), Class: "code", Audience: "hosted", Reviewed: "auto", ApprovedAt: "2026-12-02T08:30:00Z", Approver: "hosting"},
	} {
		p := sig.ApprovalV2Payload(f)
		a2.Cases = append(a2.Cases, approvalV2Vector{f.Class + "/" + f.Audience + "/" + f.Reviewed, f, p, seedOf(appr), sig.EncodePublicKey(sig.Public(appr)), sig.Sign(appr, []byte(p))})
	}

	env.Note = "Signed registry files: each signature covers \"hearth-registry-signed.v1\\n<type>\\n<payload>\" with no newline added. " + testOnly
	for _, c := range []struct {
		label string
		typ   string
		k     ed25519.PrivateKey
		doc   any
	}{
		{"keys.json, signed by the root", sig.TypeKeys, root, map[string]any{"type": sig.TypeKeys, "registry": fixture.URL, "version": 1, "issuedAt": "2026-12-01T00:00:00Z", "expires": "2027-12-01T00:00:00Z",
			"root": []any{fixture.Entry(root)}, "approval": []any{fixture.Entry(appr)}, "snapshot": []any{fixture.Entry(snap)}}},
		{"snapshot.json, signed by a snapshot key", sig.TypeSnapshot, snap, map[string]any{"type": sig.TypeSnapshot, "registry": fixture.URL, "version": 1764590400, "issuedAt": "2025-12-01T12:00:00Z", "expires": "2025-12-08T12:00:00Z",
			"files": map[string]string{"index": sha, "embers/test-ember": sha, "embers/test-ember/1.2.0": sha, "publishers/alice": sha, "keys.json": sha}}},
		{"revocations.json, signed by an approval key", sig.TypeRevocations, appr, map[string]any{"type": sig.TypeRevocations, "registry": fixture.URL, "version": 2, "issuedAt": "2026-12-01T00:00:00Z",
			"entries":     []any{map[string]string{"name": "test-ember", "version": "1.1.0", "action": "yanked", "reason": "Broken on Linux.", "at": "2026-12-01T00:00:00Z"}},
			"revokedKeys": []any{}}},
	} {
		payload, _ := jsonx.Compact(c.doc)
		e := sig.SealEnvelope(c.typ, string(payload), c.k)
		file, _ := e.Marshal()
		env.Cases = append(env.Cases, envelopeVector{c.label, c.typ, string(payload), string(sig.SignedBytes(c.typ, string(payload))),
			seedOf(c.k), e.Signatures[0].KeyID, e.Signatures[0].Sig, string(file)})
	}
	return
}

func writeOrCompare(t *testing.T, name string, v any) {
	t.Helper()
	got, err := jsonx.Pretty(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(vectorDir, name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v (run go test ./internal/sig -update once)", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s changed: a signed format or key derivation changed (go test ./internal/sig -update rewrites it, if that is truly meant)", name)
	}
}

func TestVectorsAreStable(t *testing.T) {
	keys, rel, a1, a2, env := build()
	writeOrCompare(t, "keys.json", keys)
	writeOrCompare(t, "release-v1.json", rel)
	writeOrCompare(t, "approval-v1.json", a1)
	writeOrCompare(t, "approval-v2.json", a2)
	writeOrCompare(t, "envelope.json", env)
}

// TestVectorsVerify reads the committed files (not what build makes) and
// checks every signature in them, as another implementation would.
func TestVectorsVerify(t *testing.T) {
	read := func(name string, v any) {
		b, err := os.ReadFile(filepath.Join(vectorDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	var keys vectorFile[keyVector]
	read("keys.json", &keys)
	for _, k := range keys.Cases {
		p, err := sig.ParsePublicKey(k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if sig.KeyID(p) != k.KeyID || sig.Fingerprint(p) != k.Fingerprint {
			t.Errorf("%s: key id or fingerprint mismatch", k.Label)
		}
		if k.Seed != "" {
			priv, err := sig.ParseSeed(k.Seed)
			if err != nil || sig.EncodePublicKey(sig.Public(priv)) != k.PublicKey {
				t.Errorf("%s: seed doesn't make its public key", k.Label)
			}
		}
	}
	var rel vectorFile[releaseVector]
	read("release-v1.json", &rel)
	for _, c := range rel.Cases {
		if p := sig.ReleasePayload(c.Name, c.Version, c.Protocol, c.Scopes, c.SHA256, c.Publisher); p != c.Payload {
			t.Errorf("%s: payload rebuilt differently:\n%q\n%q", c.Label, p, c.Payload)
		}
		if err := sig.Verify(c.PublicKey, []byte(c.Payload), c.Sig); err != nil {
			t.Errorf("%s: %v", c.Label, err)
		}
	}
	var a1 vectorFile[approvalV1Vector]
	read("approval-v1.json", &a1)
	for _, c := range a1.Cases {
		if p := sig.ApprovalV1Payload(c.SHA256, c.ApprovedAt, c.Operator); p != c.Payload {
			t.Errorf("%s: payload mismatch", c.Label)
		}
		if err := sig.Verify(c.PublicKey, []byte(c.Payload), c.Sig); err != nil {
			t.Errorf("%s: %v", c.Label, err)
		}
	}
	var a2 vectorFile[approvalV2Vector]
	read("approval-v2.json", &a2)
	for _, c := range a2.Cases {
		if p := sig.ApprovalV2Payload(c.Fields); p != c.Payload {
			t.Errorf("%s: payload mismatch", c.Label)
		}
		if err := sig.Verify(c.PublicKey, []byte(c.Payload), c.Sig); err != nil {
			t.Errorf("%s: %v", c.Label, err)
		}
	}
	var env vectorFile[envelopeVector]
	read("envelope.json", &env)
	for _, c := range env.Cases {
		priv, _ := sig.ParseSeed(c.Seed)
		pub := sig.Public(priv)
		if string(sig.SignedBytes(c.Type, c.Payload)) != c.SignedBytes {
			t.Errorf("%s: signed bytes mismatch", c.Label)
		}
		var doc map[string]any
		if _, err := sig.OpenEnvelope([]byte(c.File), c.Type, []ed25519.PublicKey{pub}, &doc); err != nil {
			t.Errorf("%s: %v", c.Label, err)
		}
		if _, err := sig.OpenEnvelope([]byte(c.File), "hearth-registry-other.v1", []ed25519.PublicKey{pub}, &doc); err == nil {
			t.Errorf("%s: verified under another type", c.Label)
		}
	}
}

func TestJonKeyID(t *testing.T) {
	p, err := sig.ParsePublicKey(jonPublic)
	if err != nil {
		t.Fatal(err)
	}
	if got := sig.KeyID(p); got != "ed25519:oVUI4pcw-jpCHGEyXl_j" {
		t.Fatalf("key id %s, the live registry publishes ed25519:oVUI4pcw-jpCHGEyXl_j", got)
	}
}

func TestEnvelopeRefusesTamperAndUntrusted(t *testing.T) {
	k, other := fixture.Key("root"), fixture.Key("other")
	payload := `{"type":"hearth-registry-keys.v1","version":1}`
	file, _ := sig.SealEnvelope(sig.TypeKeys, payload, k).Marshal()
	var v map[string]any
	if _, err := sig.OpenEnvelope(file, sig.TypeKeys, []ed25519.PublicKey{sig.Public(other)}, &v); err == nil {
		t.Fatal("verified with an untrusted key")
	}
	tampered := bytes.Replace(file, []byte(`\"version\":1`), []byte(`\"version\":2`), 1)
	if _, err := sig.OpenEnvelope(tampered, sig.TypeKeys, []ed25519.PublicKey{sig.Public(k)}, &v); err == nil {
		t.Fatal("verified a tampered payload")
	}
	wrongType, _ := sig.SealEnvelope(sig.TypeSnapshot, payload, k).Marshal()
	if _, err := sig.OpenEnvelope(wrongType, sig.TypeSnapshot, []ed25519.PublicKey{sig.Public(k)}, &v); err == nil {
		t.Fatal("accepted a payload whose type isn't the signed type")
	}
	// the site serves these files as they are: a node must read the payload verified here
	trusted := []ed25519.PublicKey{sig.Public(k)}
	// a second "payload" before the signed one: Go reads the last, a first-key parser the other
	twoPayloads := bytes.Replace(file, []byte("{"), []byte(`{"payload": "{\"type\":\"hearth-registry-keys.v1\",\"version\":9}",`), 1)
	for name, raw := range map[string][]byte{
		"duplicate payload": twoPayloads,
		"trailing document": append(append([]byte{}, file...), []byte(`{"payload":"x"}`)...),
		"case variant":      bytes.Replace(file, []byte(`"payload"`), []byte(`"Payload"`), 1),
	} {
		if _, err := sig.OpenEnvelope(raw, sig.TypeKeys, trusted, &v); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dupInPayload, _ := sig.SealEnvelope(sig.TypeKeys, `{"type":"hearth-registry-keys.v1","version":1,"version":2}`, k).Marshal()
	if _, err := sig.OpenEnvelope(dupInPayload, sig.TypeKeys, trusted, &v); err == nil || !bytes.Contains([]byte(err.Error()), []byte("twice")) {
		t.Errorf("duplicate key in the payload: %v", err)
	}
	if _, err := sig.OpenEnvelope(twoPayloads, sig.TypeKeys, trusted, &v); err == nil || !bytes.Contains([]byte(err.Error()), []byte("twice")) {
		t.Errorf("two payloads: %v", err)
	}
}

func TestTimesAndHelpers(t *testing.T) {
	if _, err := sig.ParseTime("2026-12-01T10:00:00Z"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"2026-12-01T10:00:00.5Z", "2026-12-01T10:00:00+00:00", "2026-12-01"} {
		if _, err := sig.ParseTime(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if !sig.IsFingerprint("ed25519:a15508e29730fa3a421c61325e5fe3a1") || sig.IsFingerprint("ed25519:A15508E29730FA3A421C61325E5FE3A1") {
		t.Error("fingerprint shape")
	}
	if _, err := sig.ParseSeed("not base64!"); err == nil {
		t.Error("bad seed accepted")
	}
}

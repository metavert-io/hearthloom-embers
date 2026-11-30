package registry

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// ErrNoKeys means registry/keys.json doesn't exist yet: the key ceremony
// hasn't happened, so nothing can be approved.
var ErrNoKeys = errors.New("registry/keys.json doesn't exist yet (run the key ceremony: hlreg keys root-init, keys new, keys sign)")

func parseKeys(list []KeyEntry) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, k := range list {
		if err := checkKeyEntry(k); err != nil {
			return nil, err
		}
		pk, _ := sig.ParsePublicKey(k.PublicKey)
		out = append(out, pk)
	}
	return out, nil
}

// OpenKeys verifies registry/keys.json against trusted root keys (the
// ones registry.json pins: the BASE revision's in a pull request), then
// checks its payload.
func OpenKeys(raw []byte, trustedRoots []KeyEntry, registryURL string) (*KeysPayload, error) {
	if raw == nil {
		return nil, ErrNoKeys
	}
	roots, err := parseKeys(trustedRoots)
	if err != nil {
		return nil, fmt.Errorf("registry.json rootKeys: %v", err)
	}
	if len(roots) == 0 {
		return nil, errors.New("registry.json pins no root key, so keys.json can't be trusted")
	}
	var kp KeysPayload
	if _, err := sig.OpenEnvelope(raw, sig.TypeKeys, roots, &kp); err != nil {
		return nil, fmt.Errorf("keys.json: %v", err)
	}
	if kp.Registry != registryURL {
		return nil, fmt.Errorf("keys.json is for %q, not %q", kp.Registry, registryURL)
	}
	if kp.Version < 1 {
		return nil, errors.New("keys.json version must be 1 or more")
	}
	if _, err := sig.ParseTime(kp.IssuedAt); err != nil {
		return nil, fmt.Errorf("keys.json issuedAt: %v", err)
	}
	exp, err := sig.ParseTime(kp.Expires)
	if err != nil {
		return nil, fmt.Errorf("keys.json expires: %v", err)
	}
	if !exp.After(Now()) {
		return nil, fmt.Errorf("keys.json expired at %s: sign a new one with the root key", kp.Expires)
	}
	for role, list := range map[string][]KeyEntry{"root": kp.Root, "retiredRoot": kp.RetiredRoot, "approval": kp.Approval, "snapshot": kp.Snapshot} {
		if _, err := parseKeys(list); err != nil {
			return nil, fmt.Errorf("keys.json %s: %v", role, err)
		}
	}
	if len(kp.Root) == 0 || len(kp.Approval) == 0 || len(kp.Snapshot) == 0 {
		return nil, errors.New("keys.json must list at least one root, approval and snapshot key")
	}
	for _, old := range kp.RetiredRoot {
		for _, k := range kp.Root {
			if k.KeyID == old.KeyID {
				return nil, fmt.Errorf("keys.json lists %s as both a root and a retired root", k.KeyID)
			}
		}
	}
	return &kp, nil
}

// KeyByID finds a key in a role list.
func KeyByID(list []KeyEntry, keyID string) (ed25519.PublicKey, bool) {
	for _, k := range list {
		if k.KeyID == keyID {
			pk, err := sig.ParsePublicKey(k.PublicKey)
			return pk, err == nil
		}
	}
	return nil, false
}

// CounterSignKey is the approval key old nodes check v1 approvals with:
// registry.json's counterSignKeyId, which must be an approval key.
func (c Config) CounterSignKey(kp *KeysPayload) (KeyEntry, error) {
	for _, k := range kp.Approval {
		if k.KeyID == c.CounterSignKeyID {
			return k, nil
		}
	}
	return KeyEntry{}, fmt.Errorf("registry.json counterSignKeyId %q isn't one of keys.json's approval keys", c.CounterSignKeyID)
}

// VerifyRelease checks a version's publisher signature over the release
// payload rebuilt from its record. It returns the key it verified under;
// for a retired key the caller checks RetiredBefore against the time the
// version was (or would be) published.
func (r *Repo) VerifyRelease(name, version string) (PublisherKey, ed25519.PublicKey, error) {
	e := r.Embers[name]
	if e == nil || e.Versions[version] == nil {
		return PublisherKey{}, nil, fmt.Errorf("no release %s %s", name, version)
	}
	rel := e.Versions[version].Release
	key, pub, _, revoked, err := PublisherKeyFor(r.Publishers[rel.Publisher], rel.Signature.KeyID)
	if err != nil {
		return key, nil, err
	}
	payload := sig.ReleasePayload(rel.Name, rel.Version, rel.Protocol, rel.Scopes, rel.ArtifactSHA256, rel.Publisher)
	if err := sig.VerifyKey(pub, []byte(payload), rel.Signature.Sig); err != nil {
		return key, nil, fmt.Errorf("publisher signature: %v", err)
	}
	if revoked {
		return key, pub, fmt.Errorf("signed with %s, a key its publisher revoked (%s)", key.KeyID, key.Reason)
	}
	return key, pub, nil
}

// ApprovalStatus is what a version's approval.json proves.
type ApprovalStatus struct {
	V1        bool       // the countersign verifies under an approval key
	V1Current bool       // ... and under the counterSign key old nodes use
	Public    []Approval // v2 approvals for audience public that verify
	Human     bool       // one of them says reviewed=human
	Errors    []string   // signatures that don't verify, or don't match the package
}

// Listable says whether a version carries what listing needs: a v1
// countersign and a v2 public approval, both verifying.
func (s ApprovalStatus) Listable() bool { return s.V1 && len(s.Public) > 0 && len(s.Errors) == 0 }

// VerifyApprovals checks a version's approvals. class is the class the
// package inspection found ("" when the package wasn't inspected: the
// approval's own class is used, and a later inspection must agree).
// publisherKey is the fingerprint of the key the release verified under.
func (r *Repo) VerifyApprovals(name, version string, kp *KeysPayload, class, publisherKey string) ApprovalStatus {
	var st ApprovalStatus
	v := r.Embers[name].Versions[version]
	if v.Approval == nil || kp == nil {
		return st
	}
	rel := v.Release
	if cs := v.Approval.Countersign; cs != nil {
		pub, ok := KeyByID(kp.Approval, cs.KeyID)
		switch {
		case !ok:
			st.Errors = append(st.Errors, fmt.Sprintf("countersign: %s isn't an approval key in keys.json", cs.KeyID))
		case sig.VerifyKey(pub, []byte(sig.ApprovalV1Payload(rel.ArtifactSHA256, cs.ApprovedAt, cs.Operator)), cs.Sig) != nil:
			st.Errors = append(st.Errors, "countersign: the signature doesn't verify")
		default:
			st.V1 = true
			st.V1Current = cs.KeyID == r.Config.CounterSignKeyID
		}
	}
	for i, ap := range v.Approval.Approvals {
		if ap.Audience != "public" {
			continue // hosted approvals are the hosted provider's, checked by its own nodes
		}
		pub, ok := KeyByID(kp.Approval, ap.KeyID)
		if !ok {
			st.Errors = append(st.Errors, fmt.Sprintf("approvals[%d]: %s isn't an approval key in keys.json", i, ap.KeyID))
			continue
		}
		payload := sig.ApprovalV2Payload(sig.V2{
			Name: rel.Name, Version: rel.Version, SHA256: rel.ArtifactSHA256, Publisher: rel.Publisher,
			PublisherKey: publisherKey, Class: ap.Class, Audience: ap.Audience, Reviewed: ap.Reviewed,
			ApprovedAt: ap.ApprovedAt, Approver: ap.Approver,
		})
		if sig.VerifyKey(pub, []byte(payload), ap.Sig) != nil {
			st.Errors = append(st.Errors, fmt.Sprintf("approvals[%d]: the signature doesn't verify (made for another release, key or class?)", i))
			continue
		}
		if class != "" && ap.Class != class {
			st.Errors = append(st.Errors, fmt.Sprintf("approvals[%d]: approved as %s, but the package is %s", i, ap.Class, class))
			continue
		}
		st.Public = append(st.Public, ap)
		if ap.Reviewed == "human" {
			st.Human = true
		}
	}
	return st
}

// ExpectedRevocations builds what revocations.json must say: removed.json
// and every publisher's revoked keys.
func (r *Repo) ExpectedRevocations() ([]Removal, []RevokedKey) {
	entries := append([]Removal{}, r.Removed.Entries...)
	var keys []RevokedKey
	for _, h := range r.PublisherHandles() {
		for _, k := range r.Publishers[h].RevokedKeys {
			pk, err := sig.ParsePublicKey(k.PublicKey)
			if err != nil {
				continue
			}
			keys = append(keys, RevokedKey{Publisher: h, Fingerprint: sig.Fingerprint(pk), Reason: k.Reason, At: k.RevokedAt})
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Publisher != keys[j].Publisher {
			return keys[i].Publisher < keys[j].Publisher
		}
		return keys[i].Fingerprint < keys[j].Fingerprint
	})
	return entries, keys
}

// OpenRevocations verifies registry/revocations.json against the
// approval keys and checks that it says what removed.json and the
// publishers' revoked keys say.
func (r *Repo) OpenRevocations(kp *KeysPayload) (*RevocationsPayload, error) {
	if r.RevocationsRaw == nil {
		return nil, nil
	}
	keys, err := parseKeys(kp.Approval)
	if err != nil {
		return nil, err
	}
	var rp RevocationsPayload
	if _, err := sig.OpenEnvelope(r.RevocationsRaw, sig.TypeRevocations, keys, &rp); err != nil {
		return nil, fmt.Errorf("revocations.json: %v", err)
	}
	if rp.Registry != r.Config.URL {
		return nil, fmt.Errorf("revocations.json is for %q, not %q", rp.Registry, r.Config.URL)
	}
	if _, err := sig.ParseTime(rp.IssuedAt); err != nil {
		return nil, fmt.Errorf("revocations.json issuedAt: %v", err)
	}
	entries, revoked := r.ExpectedRevocations()
	if !sameRemovals(rp.Entries, entries) || !reflect.DeepEqual(nonNil(rp.RevokedKeys), nonNil(revoked)) {
		return &rp, errors.New("revocations.json doesn't match removed.json and the publishers' revoked keys: sign it again (hlreg revocations sign)")
	}
	return &rp, nil
}

func sameRemovals(a, b []Removal) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func nonNil(k []RevokedKey) []RevokedKey {
	if k == nil {
		return []RevokedKey{}
	}
	return k
}

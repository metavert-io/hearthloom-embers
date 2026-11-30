// Package sig holds every signed format of the ember registry protocol:
// key ids and fingerprints, the publisher's release payload, the
// registry's v1 and v2 approval payloads, and the envelope that wraps
// keys.json, snapshot.json and revocations.json.
//
// These formats are frozen. Change a byte and every signature made under
// them fails, so the functions here build exactly the bytes the protocol
// names and nothing else.
package sig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Payload type lines.
const (
	ReleaseV1  = "hearth-ember-release.v1"
	ApprovalV1 = "hearth-ember-approval.v1"
	ApprovalV2 = "hearth-ember-approval.v2"
	SignedV1   = "hearth-registry-signed.v1"

	TypeKeys        = "hearth-registry-keys.v1"
	TypeSnapshot    = "hearth-registry-snapshot.v1"
	TypeRevocations = "hearth-registry-revocations.v1"
)

// Alg is the only signature algorithm the protocol knows.
const Alg = "ed25519"

var std = base64.StdEncoding

// ParsePublicKey reads a standard-base64 Ed25519 public key.
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := std.Strict().DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("public key isn't standard base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key is %d bytes, not %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePublicKey writes a public key as standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string { return std.EncodeToString(pub) }

// KeyID is the registry-facing name of a key: `ed25519:` and the first 20
// characters of the unpadded base64url SHA-256 of the 32 key bytes.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + base64.RawURLEncoding.EncodeToString(sum[:])[:20]
}

// Fingerprint is what a node records and compares: `ed25519:` and the
// first 32 hex digits of the SHA-256 of the 32 key bytes.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:])[:32]
}

// IsFingerprint says whether s is written as Fingerprint writes them.
func IsFingerprint(s string) bool {
	h, ok := strings.CutPrefix(s, "ed25519:")
	if !ok || len(h) != 32 {
		return false
	}
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// NewSeed makes a fresh 32-byte Ed25519 seed.
func NewSeed() ([]byte, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// EncodeSeed writes a seed as standard base64: the form every key file
// and secret holding a registry key uses.
func EncodeSeed(seed []byte) string { return std.EncodeToString(seed) }

// ParseSeed reads a standard-base64 32-byte seed (surrounding whitespace
// ignored) and returns the private key it makes. The error never quotes
// the input.
func ParseSeed(b64 string) (ed25519.PrivateKey, error) {
	raw, err := std.Strict().DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, errors.New("the key isn't a standard-base64 seed")
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("the key is %d bytes, not a %d-byte seed", len(raw), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// Public returns the public half of a private key.
func Public(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

// Sign signs payload bytes and returns the standard-base64 signature.
func Sign(priv ed25519.PrivateKey, payload []byte) string {
	return std.EncodeToString(ed25519.Sign(priv, payload))
}

// Verify checks a standard-base64 signature over payload with a
// standard-base64 public key.
func Verify(pubB64 string, payload []byte, sigB64 string) error {
	pub, err := ParsePublicKey(pubB64)
	if err != nil {
		return err
	}
	return VerifyKey(pub, payload, sigB64)
}

// VerifyKey is Verify with a parsed key.
func VerifyKey(pub ed25519.PublicKey, payload []byte, sigB64 string) error {
	raw, err := std.Strict().DecodeString(sigB64)
	if err != nil {
		return errors.New("signature isn't standard base64")
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("signature is %d bytes, not %d", len(raw), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, payload, raw) {
		return errors.New("signature does not match the payload")
	}
	return nil
}

// SortedScopes returns a sorted copy (byte order, as the client sorts).
func SortedScopes(scopes []string) []string {
	out := append([]string(nil), scopes...)
	sort.Strings(out)
	return out
}

// ReleasePayload is `hearth-ember-release.v1`, the publisher's signature
// payload. Scopes are sorted here; the caller makes sure there are no
// duplicates (the client sorts but doesn't de-duplicate).
func ReleasePayload(name, version string, protocol int, scopes []string, sha256Hex, publisher string) string {
	return fmt.Sprintf("%s\nname=%s\nversion=%s\nprotocol=%d\nscopes=%s\nsha256=%s\npublisher=%s\n",
		ReleaseV1, name, version, protocol, strings.Join(SortedScopes(scopes), ","), sha256Hex, publisher)
}

// ApprovalV1Payload is `hearth-ember-approval.v1`: "this registry approved
// these exact bytes".
func ApprovalV1Payload(sha256Hex, approvedAt, operator string) string {
	return fmt.Sprintf("%s\nsha256=%s\napprovedAt=%s\noperator=%s\n", ApprovalV1, sha256Hex, approvedAt, operator)
}

// V2 holds the fields of an approval v2 payload.
type V2 struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	SHA256       string `json:"sha256"`
	Publisher    string `json:"publisher"`
	PublisherKey string `json:"publisherKey"` // fingerprint of the key the release is signed with
	Class        string `json:"class"`        // text | code
	Audience     string `json:"audience"`     // public | hosted
	Reviewed     string `json:"reviewed"`     // human | auto
	ApprovedAt   string `json:"approvedAt"`
	Approver     string `json:"approver"`
}

// ApprovalV2Payload is `hearth-ember-approval.v2`.
func ApprovalV2Payload(a V2) string {
	return fmt.Sprintf("%s\nname=%s\nversion=%s\nsha256=%s\npublisher=%s\npublisherKey=%s\nclass=%s\naudience=%s\nreviewed=%s\napprovedAt=%s\napprover=%s\n",
		ApprovalV2, a.Name, a.Version, a.SHA256, a.Publisher, a.PublisherKey, a.Class, a.Audience, a.Reviewed, a.ApprovedAt, a.Approver)
}

// SignedBytes are the bytes an envelope signature covers: the envelope
// line, the type line and the payload verbatim, with no newline added.
func SignedBytes(typ, payload string) []byte {
	return []byte(SignedV1 + "\n" + typ + "\n" + payload)
}

// LineSafe says whether a value can go into a line-based payload: no line
// breaks, no trailing or leading space, nothing invisible to a reader.
func LineSafe(s string) bool {
	if s != strings.TrimSpace(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

// TimeFormat is RFC 3339 UTC with whole seconds and a Z.
const TimeFormat = "2006-01-02T15:04:05Z"

// FormatTime writes t in TimeFormat.
func FormatTime(t time.Time) string { return t.UTC().Truncate(time.Second).Format(TimeFormat) }

// ParseTime reads a time written exactly in TimeFormat.
func ParseTime(s string) (time.Time, error) {
	t, err := time.Parse(TimeFormat, s)
	if err != nil || t.Format(TimeFormat) != s {
		return time.Time{}, fmt.Errorf("%q isn't an RFC 3339 UTC time with whole seconds and a Z", s)
	}
	return t, nil
}

// ParseAnyTime reads any RFC 3339 time (fractions allowed): for dates the
// registry shows but doesn't sign.
func ParseAnyTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q isn't an RFC 3339 time", s)
	}
	return t, nil
}

// IsSHA256Hex says whether s is 64 lowercase hex digits.
func IsSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// SHA256Hex hashes bytes.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

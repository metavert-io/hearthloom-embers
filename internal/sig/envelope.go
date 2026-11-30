package sig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
)

// Envelope wraps keys.json, snapshot.json and revocations.json:
// a JSON document carried as a string, and signatures over
// SignedBytes(type, payload).
type Envelope struct {
	Payload    string        `json:"payload"`
	Signatures []EnvelopeSig `json:"signatures"`
}

// EnvelopeSig is one signature in an envelope.
type EnvelopeSig struct {
	KeyID string `json:"keyId"`
	Sig   string `json:"sig"`
}

// SealEnvelope signs payload (already JSON) under typ with every key.
func SealEnvelope(typ, payload string, keys ...ed25519.PrivateKey) Envelope {
	env := Envelope{Payload: payload}
	msg := SignedBytes(typ, payload)
	for _, k := range keys {
		env.Signatures = append(env.Signatures, EnvelopeSig{KeyID: KeyID(Public(k)), Sig: Sign(k, msg)})
	}
	return env
}

// Marshal writes an envelope as indented JSON with a trailing newline.
func (e Envelope) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseEnvelope reads an envelope file: one document, no duplicate keys
// and no unknown fields, since the site serves these files as they are and
// a node's parser must read the same payload this one verified. It doesn't
// look inside the payload: verify first, then parse (OpenEnvelope does
// both in order).
func ParseEnvelope(raw []byte) (Envelope, error) {
	var env Envelope
	if err := jsonx.Strict(raw, &env); err != nil {
		return env, fmt.Errorf("not a signed registry file: %w", err)
	}
	if env.Payload == "" {
		return env, errors.New("not a signed registry file: no payload")
	}
	return env, nil
}

// VerifiedBy returns the keys (from trusted, by key id) whose signatures
// over the envelope verify. A signature by a key not in trusted, or one
// that doesn't verify, is ignored.
func (e Envelope) VerifiedBy(typ string, trusted []ed25519.PublicKey) []ed25519.PublicKey {
	msg := SignedBytes(typ, e.Payload)
	var out []ed25519.PublicKey
	for _, s := range e.Signatures {
		for _, k := range trusted {
			if KeyID(k) != s.KeyID {
				continue
			}
			if VerifyKey(k, msg, s.Sig) == nil {
				out = append(out, k)
			}
		}
	}
	return out
}

// OpenEnvelope verifies that at least one trusted key signed the
// envelope, THEN parses the payload into v and checks its `type`.
func OpenEnvelope(raw []byte, typ string, trusted []ed25519.PublicKey, v any) ([]ed25519.PublicKey, error) {
	env, err := ParseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	by := env.VerifiedBy(typ, trusted)
	if len(by) == 0 {
		return nil, fmt.Errorf("no valid signature by a trusted key (%d signature(s) present)", len(env.Signatures))
	}
	if err := jsonx.Lenient([]byte(env.Payload), v); err != nil {
		return nil, fmt.Errorf("payload doesn't parse: %w", err)
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal([]byte(env.Payload), &head); err != nil || head.Type != typ {
		return nil, fmt.Errorf("payload type is %q, want %q", head.Type, typ)
	}
	return by, nil
}

// PeekPayload parses an envelope's payload WITHOUT verifying it: only for
// reading the previous version number of a file the caller is about to
// replace and sign again.
func PeekPayload(raw []byte, v any) error {
	env, err := ParseEnvelope(raw)
	if err != nil {
		return err
	}
	return jsonx.Lenient([]byte(env.Payload), v)
}

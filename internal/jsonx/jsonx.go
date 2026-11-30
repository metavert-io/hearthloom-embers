// Package jsonx reads JSON the strict way the registry needs: one
// document, no duplicate keys (two parsers would disagree on which one
// counts), and, for the registry's own files, no unknown fields.
package jsonx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// NoDuplicateKeys walks a JSON document and fails on any object that
// names a key twice, or on anything after the document.
func NoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walk(dec, ""); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("more than one JSON document")
	}
	return nil
}

func walk(dec *json.Decoder, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := kt.(string)
			if seen[key] {
				return fmt.Errorf("the key %q appears twice in %s", key, where(path))
			}
			seen[key] = true
			if err := walk(dec, path+"."+key); err != nil {
				return err
			}
		}
		_, err := dec.Token() // }
		return err
	case '[':
		for i := 0; dec.More(); i++ {
			if err := walk(dec, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		_, err := dec.Token() // ]
		return err
	}
	return nil
}

func where(path string) string {
	if path == "" {
		return "the top-level object"
	}
	return path[1:]
}

// Strict decodes one document into v: duplicate keys and unknown fields
// are errors.
func Strict(raw []byte, v any) error {
	if err := NoDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// Lenient decodes one document into v: duplicate keys are errors,
// unknown fields are ignored (a package manifest may carry its own).
func Lenient(raw []byte, v any) error {
	if err := NoDuplicateKeys(raw); err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// Pretty writes v as two-space indented JSON with a trailing newline and
// no HTML escaping.
func Pretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Compact writes v as compact JSON with no HTML escaping and no trailing
// newline: the form signed payload documents use.
func Compact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

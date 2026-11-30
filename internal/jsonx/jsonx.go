// Package jsonx reads JSON the strict way the registry needs: one
// document, no duplicate keys (two parsers would disagree on which one
// counts), field names written exactly, and, for the registry's own
// files, no unknown fields.
//
// Go's decoder matches a field name in any case and lets the last of two
// spellings win, where a node's parser matches it exactly. So "tools"
// and "Tools" in one object are a duplicate here, and a key that differs
// from a field's name only by case is refused: otherwise the checker and
// a node would read different documents from the same bytes.
package jsonx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"unicode"
)

// NoDuplicateKeys walks a JSON document and fails on any object that
// names a key twice, in any case (Go's decoder folds case the way
// strings.EqualFold does), or on anything after the document.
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
		seen := map[string]string{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := kt.(string)
			if prev, dup := seen[fold(key)]; dup {
				if prev == key {
					return fmt.Errorf("the key %q appears twice in %s", key, where(path))
				}
				return fmt.Errorf("the keys %q and %q in %s differ only by case", prev, key, where(path))
			}
			seen[fold(key)] = key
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

// fold maps a key to one spelling per case-folding class: each rune
// becomes the smallest rune of its simple-folding orbit, so fold(a) ==
// fold(b) exactly when strings.EqualFold(a, b).
func fold(s string) string {
	var b strings.Builder
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

func where(path string) string {
	if path == "" {
		return "the top-level object"
	}
	return path[1:]
}

// Strict decodes one document into v: duplicate keys, field names in
// another case and unknown fields are errors.
func Strict(raw []byte, v any) error {
	if err := NoDuplicateKeys(raw); err != nil {
		return err
	}
	if err := exactNames(raw, v); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// Lenient decodes one document into v: duplicate keys and field names in
// another case are errors, unknown fields are ignored (a package manifest
// may carry its own).
func Lenient(raw []byte, v any) error {
	if err := NoDuplicateKeys(raw); err != nil {
		return err
	}
	if err := exactNames(raw, v); err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

var (
	rawMessageType  = reflect.TypeOf(json.RawMessage(nil))
	unmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
)

// exactNames refuses a key that names one of v's fields in another case.
// A document that doesn't parse is left to the decoder to report.
func exactNames(raw []byte, v any) error {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return nil
	}
	return namesIn(doc, reflect.TypeOf(v), "")
}

func namesIn(doc any, t reflect.Type, path string) error {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t == rawMessageType || t.Kind() == reflect.Interface || reflect.PointerTo(t).Implements(unmarshalerType) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil
		}
		fields := jsonFields(t)
		for _, k := range sortedKeys(obj) {
			if ft, ok := fields[k]; ok {
				if err := namesIn(obj[k], ft, path+"."+k); err != nil {
					return err
				}
				continue
			}
			for name := range fields {
				if strings.EqualFold(name, k) {
					return fmt.Errorf("the key %q in %s must be written %q", k, where(path), name)
				}
			}
		}
	case reflect.Slice, reflect.Array:
		arr, ok := doc.([]any)
		if !ok {
			return nil
		}
		for i, el := range arr {
			if err := namesIn(el, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case reflect.Map:
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil
		}
		for _, k := range sortedKeys(obj) {
			if err := namesIn(obj[k], t.Elem(), path+"."+k); err != nil {
				return err
			}
		}
	}
	return nil
}

// jsonFields lists the names encoding/json decodes a struct's fields
// under, with each field's type (embedded structs' fields included).
func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				for k, v := range jsonFields(ft) {
					if _, taken := out[k]; !taken {
						out[k] = v
					}
				}
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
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

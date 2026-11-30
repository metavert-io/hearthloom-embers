package jsonx

import (
	"encoding/json"
	"strings"
	"testing"
)

type inner struct {
	Command string `json:"command"`
}

type doc struct {
	Tools  json.RawMessage   `json:"tools"`
	Launch map[string]string `json:"launch"`
	Items  []inner           `json:"items"`
	Embedded
}

type Embedded struct {
	Publisher string `json:"publisher"`
}

func TestCaseFolding(t *testing.T) {
	var d doc
	for raw, want := range map[string]string{
		`{"tools":[1],"Tools":null}`:                "differ only by case",
		`{"tools":[1],"tools":[2]}`:                 "appears twice",
		`{"launch":{"darwin":"bin/a","Darwin":""}}`: "differ only by case",
		// the Kelvin sign folds to k, the long s to s, as Go's decoder folds them
		"{\"tools\":[1],\"toolſ\":null}": "differ only by case",
		`{"Tools":[1]}`:                  `must be written "tools"`,
		`{"items":[{"Command":"x"}]}`:    `must be written "command"`,
		`{"PUBLISHER":"x"}`:              `must be written "publisher"`,
		`{"tools":[1]} {"tools":[2]}`:    "more than one JSON document",
	} {
		err := Lenient([]byte(raw), &d)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", raw, want, err)
		}
	}
	// a map's keys are its own: only duplicates count there
	if err := Lenient([]byte(`{"launch":{"darwin":"bin/a","linux":"bin/b"},"other":{"A":1,"b":2}}`), &d); err != nil {
		t.Fatal(err)
	}
	if err := Strict([]byte(`{"tools":null,"unknown":1}`), &d); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("strict: %v", err)
	}
	if fold("K") != fold("k") || fold("ſ") != fold("S") || fold("a") == fold("b") {
		t.Fatal("fold")
	}
}

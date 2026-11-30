package textdiff

import (
	"strings"
	"testing"
)

func TestUnified(t *testing.T) {
	a := "one\ntwo\nthree\nfour\nfive\n"
	b := "one\ntwo\n3\nfour\nfive\nsix\n"
	d, ok := Unified("a", "b", a, b, 1)
	if !ok {
		t.Fatal("not diffed")
	}
	for _, want := range []string{"--- a\n+++ b\n", "-three\n", "+3\n", "+six\n"} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q in\n%s", want, d)
		}
	}
	if d, _ := Unified("a", "b", a, a, 3); d != "" {
		t.Error("equal texts differ")
	}
	if d, _ := Unified("a", "b", "", "new\n", 3); !strings.Contains(d, "+new") {
		t.Errorf("from empty: %s", d)
	}
}

func TestTooDifferent(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < MaxEdits; i++ {
		a.WriteString("a\n")
		b.WriteString("b\n")
	}
	if _, ok := Unified("a", "b", a.String(), b.String(), 3); ok {
		t.Error("expected to give up")
	}
}

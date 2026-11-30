package names

import (
	"slices"
	"testing"
)

func TestValid(t *testing.T) {
	for _, ok := range []string{"hpresence", "h-tesla2", "a", "x1-y2-z3"} {
		if err := Valid(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-x", "x-", "a--b", "Caps", "a_b", "a.b", "a/b", "../x", "x?y", "ünï", "abcdefghijabcdefghijabcdefghijabcdefghijk"} {
		if Valid(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReserved(t *testing.T) {
	for _, r := range []string{"hearthloom", "hearthloom-tools", "official", "verified", "tesla-official", "my-verified-thing", "admin", "self", "ui", "own-keys", "hearthlaunch-x"} {
		if Reserved(r) == "" {
			t.Errorf("%s not reserved", r)
		}
	}
	for _, ok := range []string{"hpresence", "htesla", "notes-helper", "officialish"} {
		if why := Reserved(ok); why != "" {
			t.Errorf("%s reserved: %s", ok, why)
		}
	}
}

func TestLookalikes(t *testing.T) {
	existing := []string{"hpresence", "htesla"}
	cases := map[string][]string{
		"hpresense":  {"hpresence"},
		"htes1a":     {"htesla"},
		"h-tesla":    {"htesla"},
		"hearthlom":  {"hearthloom"},
		"notes-help": nil,
		"hpresence":  nil,
	}
	for name, want := range cases {
		got := Lookalikes(name, existing)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
	if Distance("kitten", "sitting") != 3 {
		t.Error("distance")
	}
}

package semver

import (
	"sort"
	"testing"
)

func TestParse(t *testing.T) {
	for _, ok := range []string{"0.7.2", "1.0.0-rc.1", "10.20.30", "1.0.0-alpha-1"} {
		if _, err := Parse(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1", "1.0", "01.0.0", "1.0.0+build", "1.0.0-", "1.0.0-01", "v1.0.0", "1.0.0/../x", "1..0"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOrder(t *testing.T) {
	vs := []string{"1.0.0", "0.10.0", "1.0.0-rc.1", "0.9.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.11", "1.0.0-beta.2"}
	sort.Slice(vs, func(i, j int) bool { return Less(vs[i], vs[j]) })
	want := []string{"0.9.0", "0.10.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"}
	for i := range want {
		if vs[i] != want[i] {
			t.Fatalf("got %v", vs)
		}
	}
}

func TestLongNumericPrereleases(t *testing.T) {
	big, bigger := "1.0.0-18446744073709551616", "1.0.0-18446744073709551617" // past uint64
	a, _ := Parse(big)
	b, _ := Parse(bigger)
	if Compare(a, b) != -1 || Compare(b, a) != 1 || Compare(a, a) != 0 {
		t.Fatalf("%d %d %d", Compare(a, b), Compare(b, a), Compare(a, a))
	}
	if !Less("1.0.0-9", "1.0.0-10") || !Less("1.0.0-99999999999999999999", "1.0.0-100000000000000000000") || !Less("1.0.0-99", "1.0.0-a") {
		t.Fatal("numeric order")
	}
}

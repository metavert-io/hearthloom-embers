// Package semver reads the versions the registry accepts —
// MAJOR.MINOR.PATCH with an optional pre-release, no build metadata (a
// version is a URL segment) — and orders them by SemVer 2.0 precedence.
package semver

import (
	"fmt"
	"strconv"
	"strings"
)

// Version is a parsed version.
type Version struct {
	Major, Minor, Patch uint64
	Pre                 []string
	Raw                 string
}

// Parse reads a version, refusing anything but plain SemVer without
// build metadata.
func Parse(s string) (Version, error) {
	v := Version{Raw: s}
	if s == "" || len(s) > 64 {
		return v, fmt.Errorf("%q isn't a version (1-64 characters)", s)
	}
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("%q isn't a version: write MAJOR.MINOR.PATCH, e.g. 1.2.0", s)
	}
	nums := make([]uint64, 3)
	for i, p := range parts {
		n, err := numeric(p)
		if err != nil {
			return v, fmt.Errorf("%q isn't a version: %v", s, err)
		}
		nums[i] = n
	}
	v.Major, v.Minor, v.Patch = nums[0], nums[1], nums[2]
	if hasPre {
		if pre == "" {
			return v, fmt.Errorf("%q isn't a version: empty pre-release", s)
		}
		for _, id := range strings.Split(pre, ".") {
			if id == "" {
				return v, fmt.Errorf("%q isn't a version: empty pre-release part", s)
			}
			for _, c := range id {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
					return v, fmt.Errorf("%q isn't a version: pre-release holds only [0-9A-Za-z-]", s)
				}
			}
			if allDigits(id) && len(id) > 1 && id[0] == '0' {
				return v, fmt.Errorf("%q isn't a version: numeric pre-release part with a leading zero", s)
			}
			v.Pre = append(v.Pre, id)
		}
	}
	return v, nil
}

func numeric(p string) (uint64, error) {
	if p == "" || !allDigits(p) {
		return 0, fmt.Errorf("%q isn't a number", p)
	}
	if len(p) > 1 && p[0] == '0' {
		return 0, fmt.Errorf("%q has a leading zero", p)
	}
	return strconv.ParseUint(p, 10, 64)
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// Prerelease says whether v has a pre-release part.
func (v Version) Prerelease() bool { return len(v.Pre) > 0 }

// Compare returns -1, 0 or 1 by SemVer precedence.
func Compare(a, b Version) int {
	for _, d := range [][2]uint64{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a.Pre) == 0 && len(b.Pre) == 0:
		return 0
	case len(a.Pre) == 0:
		return 1
	case len(b.Pre) == 0:
		return -1
	}
	for i := 0; i < len(a.Pre) && i < len(b.Pre); i++ {
		x, y := a.Pre[i], b.Pre[i]
		if x == y {
			continue
		}
		xn, yn := allDigits(x), allDigits(y)
		switch {
		case xn && yn:
			// compared as numbers of any length: fewer digits is smaller,
			// then digit by digit (a uint64 would saturate)
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			switch {
			case len(x) < len(y), len(x) == len(y) && x < y:
				return -1
			case x == y:
				continue
			}
			return 1
		case xn:
			return -1
		case yn:
			return 1
		case x < y:
			return -1
		default:
			return 1
		}
	}
	switch {
	case len(a.Pre) < len(b.Pre):
		return -1
	case len(a.Pre) > len(b.Pre):
		return 1
	}
	return 0
}

// Less orders raw version strings; unparseable ones sort first.
func Less(a, b string) bool {
	va, ea := Parse(a)
	vb, eb := Parse(b)
	switch {
	case ea != nil && eb != nil:
		return a < b
	case ea != nil:
		return true
	case eb != nil:
		return false
	}
	return Compare(va, vb) < 0
}

// Package names holds the registry's rules for ember names and publisher
// handles: flat `[a-z0-9-]{1,40}` (a node uses the name as its storage
// namespace and a URL segment), a reserved list, and a lookalike check.
package names

import (
	"fmt"
	"strings"
)

// MaxLen is the longest name or handle.
const MaxLen = 40

// Valid says whether s is a plain name: 1-40 of [a-z0-9-], not starting
// or ending with '-', and no "--" (a node accepts those; the registry
// refuses them because they make names that read alike).
func Valid(s string) error {
	if s == "" || len(s) > MaxLen {
		return fmt.Errorf("%q: a name is 1-%d characters", s, MaxLen)
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return fmt.Errorf("%q: a name holds only a-z, 0-9 and -", s)
		}
	}
	if strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") || strings.Contains(s, "--") {
		return fmt.Errorf("%q: a name doesn't start or end with - or hold --", s)
	}
	return nil
}

// reservedExact are words no ember or publisher may take: first-party
// product names, words that claim authority, and words the node's own
// routes and this site's paths use.
var reservedExact = map[string]bool{
	"hearthloom": true, "hearthlaunch": true, "hearth": true, "metavert": true,
	"ember": true, "embers": true, "official": true, "verified": true,
	"admin": true, "administrator": true, "root": true, "system": true, "staff": true,
	"moderator": true, "security": true, "support": true, "help": true,
	"registry": true, "api": true, "www": true, "packages": true, "publishers": true,
	"publish": true, "terms": true, "removed": true, "assets": true, "static": true,
	"index": true, "latest": true, "all": true, "new": true, "search": true,
	// the node's /v1/plugins/<word> routes
	"self": true, "ui": true, "contributions": true, "own-keys": true,
	"inspect": true, "upload": true, "install": true,
	"null": true, "undefined": true,
}

// reservedPrefixes may not begin a name.
var reservedPrefixes = []string{"hearthloom-", "hearthlaunch-", "metavert-", "official-", "verified-"}

// reservedParts may not be any hyphen-separated part of a name.
var reservedParts = []string{"official", "verified", "hearthloom", "hearthlaunch"}

// Reserved says why a name is reserved, or "" when it isn't.
func Reserved(s string) string {
	if reservedExact[s] {
		return fmt.Sprintf("%q is reserved", s)
	}
	for _, p := range reservedPrefixes {
		if strings.HasPrefix(s, p) {
			return fmt.Sprintf("names starting %q are reserved", p)
		}
	}
	for _, part := range strings.Split(s, "-") {
		for _, r := range reservedParts {
			if part == r {
				return fmt.Sprintf("names with the part %q are reserved", r)
			}
		}
	}
	return ""
}

// Protected are names the lookalike check compares against besides the
// registry's own: the first-party product names.
var Protected = []string{"hearthloom", "hearthlaunch", "hearth", "metavert"}

// Lookalikes returns the names among existing (and Protected) within edit
// distance 2 of s, after folding characters that read alike. s itself is
// never reported.
func Lookalikes(s string, existing []string) []string {
	var out []string
	seen := map[string]bool{s: true}
	fs := fold(s)
	for _, list := range [][]string{existing, Protected} {
		for _, e := range list {
			if seen[e] {
				continue
			}
			seen[e] = true
			if Distance(s, e) <= 2 || Distance(fs, fold(e)) <= 1 {
				out = append(out, e)
			}
		}
	}
	return out
}

// fold maps characters that read alike onto one: 0→o, 1→l, i→l, 5→s,
// rn→m, vv→w, and drops hyphens.
func fold(s string) string {
	r := strings.NewReplacer("rn", "m", "vv", "w", "-", "", "0", "o", "1", "l", "i", "l", "5", "s", "3", "e", "4", "a", "7", "t")
	return r.Replace(s)
}

// Distance is the Levenshtein edit distance between a and b.
func Distance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

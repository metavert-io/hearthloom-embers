package pkgcheck

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// TextProblem is one finding in a contributed text.
type TextProblem struct {
	Line, Col int
	Rune      rune
	What      string
}

func (p TextProblem) String() string {
	return fmt.Sprintf("line %d, column %d: %s (U+%04X)", p.Line, p.Col, p.What, p.Rune)
}

// unseen says why a character is refused in contributed text, or "" when
// it may appear. It is the node's own set of characters a reader can't
// see (controls, format characters, fillers, selectors, the tag block,
// private use) plus the line separators a node counts as whitespace, so
// what the reviewer reads is everything an agent would read.
func unseen(r rune) string {
	switch {
	case r == '\t' || r == '\n' || r == '\r':
		return ""
	case r < 0x20 || r == 0x7f:
		return "a control character"
	case r >= 0x80 && r <= 0x9f:
		return "a C1 control character"
	case r == 0x0085 || r == 0x2028 || r == 0x2029:
		return "a line separator a reader doesn't see as one"
	case r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
		return "a bidirectional control (it reorders what a reader sees)"
	case r == 0x00ad || r == 0x034f || r == 0x115f || r == 0x1160 || r == 0x17b4 || r == 0x17b5 ||
		(r >= 0x180b && r <= 0x180f) || (r >= 0x200b && r <= 0x200d) || (r >= 0x2060 && r <= 0x2065) ||
		(r >= 0x206a && r <= 0x206f) || r == 0x3164 || r == 0xfeff || r == 0xffa0 ||
		(r >= 0xfff9 && r <= 0xfffb) || (r >= 0x13430 && r <= 0x1343f) || (r >= 0x1bca0 && r <= 0x1bca3) ||
		(r >= 0x1d173 && r <= 0x1d17a) || r == 0x2800:
		return "an invisible character"
	case (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef):
		return "a variation selector"
	case r >= 0xe0000 && r <= 0xe007f:
		return "a Unicode tag character (invisible text)"
	case (r >= 0xe000 && r <= 0xf8ff) || (r >= 0xf0000 && r <= 0xffffd) || (r >= 0x100000 && r <= 0x10fffd):
		return "a private-use character"
	case r == 0xfffe || r == 0xffff || (r >= 0xfdd0 && r <= 0xfdef) || r&0xfffe == 0xfffe:
		return "a noncharacter"
	}
	return ""
}

// emojiBase says whether r can carry an emoji presentation selector or a
// joiner in ordinary writing.
func emojiBase(r rune) bool {
	return (r >= 0x2190 && r <= 0x2bff) || (r >= 0x1f000 && r <= 0x1faff) || r == 0x00a9 || r == 0x00ae ||
		r == 0x203c || r == 0x2049 || r == 0x2122 || r == 0x2139 || (r >= 0x3030 && r <= 0x303d) ||
		r == 0x3297 || r == 0x3299 || (r >= '0' && r <= '9') || r == '#' || r == '*'
}

// CheckText reads a contributed text and lists every reason it can't be
// shown to a reviewer as it is: invalid UTF-8, characters a reader can't
// see, and a carriage return anywhere but before a line feed. What
// writing needs passes: one emoji presentation selector (U+FE0F) after an
// emoji, and a zero-width joiner between two emoji.
func CheckText(b []byte) []TextProblem {
	var out []TextProblem
	if !utf8.Valid(b) {
		line := 1 + strings.Count(string(b[:firstInvalid(b)]), "\n")
		return []TextProblem{{Line: line, Col: 1, Rune: utf8.RuneError, What: "not valid UTF-8 text"}}
	}
	rs := []rune(string(b))
	line, col := 1, 0
	for i, r := range rs {
		col++
		if r == '\n' {
			line++
			col = 0
			continue
		}
		prev, next := rune(0), rune(0)
		if i > 0 {
			prev = rs[i-1]
		}
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		why := unseen(r)
		if r == '\r' && next != '\n' {
			// a terminal moves back to the line's start and writes over what came before
			why = "a carriage return that doesn't end a line (it can hide text on a terminal)"
		}
		if why == "" {
			continue
		}
		if r == 0xfe0f && emojiBase(prev) && next != 0xfe0f && unseen(next) != "a variation selector" {
			continue
		}
		if r == 0x200d && (emojiBase(prev) || prev == 0xfe0f || (prev >= 0x1f3fb && prev <= 0x1f3ff)) && emojiBase(next) {
			continue
		}
		out = append(out, TextProblem{Line: line, Col: col, Rune: r, What: why})
		if len(out) >= 20 {
			break
		}
	}
	return out
}

func firstInvalid(b []byte) int {
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n <= 1 {
			return i
		}
		i += n
	}
	return len(b)
}

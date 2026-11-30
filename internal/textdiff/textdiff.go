// Package textdiff writes a unified line diff, for the review summary's
// "what changed in the text since the last approved version".
package textdiff

import (
	"fmt"
	"strings"
)

// MaxEdits bounds the work: past this many differing lines the diff is
// reported as too large and the reader reads the full text instead.
const MaxEdits = 2000

type op struct {
	kind byte // ' ', '-', '+'
	line string
}

// Unified returns a unified diff of a → b with `context` lines around each
// change, or "" when they are equal. The second result is false when the
// texts differ too much to diff within MaxEdits.
func Unified(aName, bName, a, b string, context int) (string, bool) {
	if a == b {
		return "", true
	}
	al, bl := split(a), split(b)
	ops, ok := diff(al, bl)
	if !ok {
		return "", false
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", aName, bName)
	// walk ops into hunks
	type pos struct{ a, b int }
	n := len(ops)
	i := 0
	for i < n {
		// find next change
		for i < n && ops[i].kind == ' ' {
			i++
		}
		if i >= n {
			break
		}
		start := max(i-context, 0)
		// extend end while changes are within 2*context of each other
		end := i
		for j := i; j < n; j++ {
			if ops[j].kind != ' ' {
				end = j
				continue
			}
			if j-end > 2*context {
				break
			}
		}
		stop := min(end+context+1, n)
		// line numbers at start
		var p pos
		for k := 0; k < start; k++ {
			switch ops[k].kind {
			case ' ':
				p.a++
				p.b++
			case '-':
				p.a++
			case '+':
				p.b++
			}
		}
		var ac, bc int
		for k := start; k < stop; k++ {
			switch ops[k].kind {
			case ' ':
				ac++
				bc++
			case '-':
				ac++
			case '+':
				bc++
			}
		}
		fmt.Fprintf(&out, "@@ -%s +%s @@\n", rng(p.a, ac), rng(p.b, bc))
		for k := start; k < stop; k++ {
			out.WriteByte(ops[k].kind)
			out.WriteString(ops[k].line)
			out.WriteByte('\n')
		}
		i = stop
	}
	return out.String(), true
}

func rng(start, count int) string {
	if count == 0 {
		return fmt.Sprintf("%d,0", start)
	}
	if count == 1 {
		return fmt.Sprintf("%d", start+1)
	}
	return fmt.Sprintf("%d,%d", start+1, count)
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// diff is Myers' O(ND) algorithm, returning the edit script. It keeps
// only what each round needs to backtrack (O(D^2) memory) and gives up
// past MaxEdits differing lines.
func diff(a, b []string) ([]op, bool) {
	n, m := len(a), len(b)
	maxD := min(n+m, MaxEdits)
	off := maxD + 1
	v := make([]int, 2*maxD+3)
	// trace[d] holds round d-1's x for k in [-(d-1), d-1]
	trace := make([][]int, 0, 16)
	found := -1
	for d := 0; d <= maxD; d++ {
		if d == 0 {
			trace = append(trace, nil)
		} else {
			snap := make([]int, 2*d-1)
			copy(snap, v[off-d+1:off+d])
			trace = append(trace, snap)
		}
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = d
				break
			}
		}
		if found >= 0 {
			break
		}
	}
	if found < 0 {
		return nil, false
	}
	var rev []op
	x, y := n, m
	for d := found; d > 0; d-- {
		prev := trace[d]
		at := func(k int) int { return prev[k+d-1] }
		k := x - y
		var pk int
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := at(pk)
		py := px - pk
		for x > px && y > py {
			x--
			y--
			rev = append(rev, op{' ', a[x]})
		}
		if x == px {
			y--
			rev = append(rev, op{'+', b[y]})
		} else {
			x--
			rev = append(rev, op{'-', a[x]})
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, op{' ', a[x]})
	}
	out := make([]op, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return out, true
}

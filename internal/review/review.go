// Package review writes the Markdown a person reads before approving a
// version: its manifest, scopes and changes against the previous approved
// version, its class, the full text of every recipe and skill it brings,
// and a diff of that text. Everything a publisher wrote is shown inside
// fenced blocks long enough that it can't close them.
package review

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/pkgcheck"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/textdiff"
)

// ScopeWords say what each scope lets an ember do, in plain words.
var ScopeWords = map[string]string{
	"read":   "read your record (search, memories, people and places, your Desk)",
	"ingest": "add memories to your record",
	"notify": "send you notifications",
}

// fence returns a code fence longer than any run of backticks in text.
func fence(text string) string {
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}

func block(b *strings.Builder, lang, text string) {
	f := fence(text)
	fmt.Fprintf(b, "%s%s\n%s", f, lang, text)
	if !strings.HasSuffix(text, "\n") {
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "%s\n\n", f)
}

// inline escapes text for one Markdown line outside a fence.
func inline(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '`', '*', '_', '[', ']', '<', '>', '#', '|', '~', '&':
			b.WriteRune('\\')
			b.WriteRune(r)
		case '\n', '\r':
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// code writes s as inline code on one line: a backtick can't close it
// and a line break can't start a line of its own.
func code(s string) string {
	var b strings.Builder
	b.WriteByte('`')
	for _, r := range s {
		switch {
		case r == '`':
			b.WriteRune('\'')
		case r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 || r == 0x85:
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('`')
	return b.String()
}

// Summary writes the review for the report's reviewed versions, then its
// problems, then other changed files.
func Summary(rep *check.Report) string {
	var b strings.Builder
	errs, warns := rep.Errors(), rep.Warnings()
	b.WriteString("# Ember registry check\n\n")
	switch {
	case len(errs) == 0:
		fmt.Fprintf(&b, "**Passed** — %d warning(s).\n\n", len(warns))
	default:
		fmt.Fprintf(&b, "**Failed** — %d error(s), %d warning(s). Errors are listed at the end.\n\n", len(errs), len(warns))
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "> %s\n\n", n)
	}
	reviewed := 0
	for _, v := range rep.Versions {
		if v.Reviewed {
			reviewed++
		}
	}
	if reviewed == 0 {
		b.WriteString("No new or changed versions.\n\n")
	}
	for _, v := range rep.Versions {
		if v.Reviewed {
			Version(&b, rep, v)
		}
	}
	other(&b, rep)
	problems(&b, "Errors", errs)
	problems(&b, "Warnings", warns)
	return b.String()
}

func problems(b *strings.Builder, title string, ps []registry.Problem) {
	if len(ps) == 0 {
		return
	}
	fmt.Fprintf(b, "## %s\n\n", title)
	for _, p := range ps {
		where := p.File
		if where == "" {
			where = "(pull request)"
		}
		fmt.Fprintf(b, "- %s: %s\n", code(where), inline(p.Message))
	}
	b.WriteString("\n")
}

// Version writes one version's review.
func Version(b *strings.Builder, rep *check.Report, v *check.Version) {
	rel := v.Release
	status := "new version"
	if !v.New {
		status = "approval changed"
	}
	fmt.Fprintf(b, "## %s %s — by %s (%s)\n\n", inline(v.Name), inline(v.Version), inline(rel.Publisher), status)
	p := v.Package
	if p == nil {
		fmt.Fprintf(b, "The package couldn't be inspected: %s\n\n", inline(v.PackageErr))
	}
	b.WriteString("| | |\n|---|---|\n")
	if p != nil {
		class := "**text** — recipes and skills only: no program, no pages, no public files"
		if p.Class == "code" {
			class = "**code** — " + inline(strings.Join(p.CodeReasons, "; "))
		}
		fmt.Fprintf(b, "| Class | %s |\n", class)
	}
	fmt.Fprintf(b, "| Scopes | %s |\n", scopeLine(rel.Scopes))
	fmt.Fprintf(b, "| Package | sha256 %s, %d bytes |\n", code(rel.ArtifactSHA256), rel.ArtifactSize)
	fmt.Fprintf(b, "| Fetched from | %s |\n", inline(orDash(v.PackageFrom)))
	if rel.Source.Repository != "" {
		fmt.Fprintf(b, "| Source | %s at %s |\n", inline(rel.Source.Repository), code(rel.Source.Commit))
	} else {
		b.WriteString("| Source | not given |\n")
	}
	sigLine := "✓ verified, key `" + v.KeyID + "` (fingerprint `" + v.KeyFingerprint + "`)"
	if v.SigErr != "" {
		sigLine = "✗ " + inline(v.SigErr)
	}
	fmt.Fprintf(b, "| Publisher signature | %s |\n", sigLine)
	fmt.Fprintf(b, "| Approvals | %s |\n", approvalLine(v))
	if at := v.PublishedAt(); at != "" {
		fmt.Fprintf(b, "| Published | %s (its approval; nodes see this as publishedAt) |\n", at)
	} else {
		b.WriteString("| Published | not yet: a version is published when it is approved |\n")
	}
	if v.Removal != nil {
		fmt.Fprintf(b, "| Removed | %s: %s |\n", inline(v.Removal.Action), inline(v.Removal.Reason))
	}
	if v.Prev != "" {
		fmt.Fprintf(b, "| Compared with | %s (the previous approved version) |\n", v.Prev)
	} else {
		b.WriteString("| Compared with | nothing: no earlier approved version in this registry |\n")
	}
	b.WriteString("\n")
	if p == nil || len(p.ManifestRaw) == 0 {
		return
	}
	if v.Prev != "" {
		b.WriteString("### Changes since " + v.Prev + "\n\n")
		if v.PrevPackage == nil {
			fmt.Fprintf(b, "The previous package couldn't be read: %s\n\n", inline(v.PrevErr))
		} else {
			lines := Changes(v.PrevPackage, p)
			if len(lines) == 0 {
				b.WriteString("Nothing a node asks about changed (scopes, program, pages, public files, placement, recipes and skills).\n\n")
			}
			for _, l := range lines {
				fmt.Fprintf(b, "- %s\n", l)
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("### Manifest (" + code(p.ManifestName) + ")\n\n")
	block(b, "json", prettyJSON(p.ManifestRaw))
	b.WriteString("### Files\n\n")
	files := strings.Builder{}
	for _, f := range p.Files {
		exec := ""
		if f.Exec {
			exec = " (executable)"
		}
		fmt.Fprintf(&files, "%s  %d bytes  sha256 %s%s\n", f.Path, f.Size, f.SHA256, exec)
	}
	block(b, "text", files.String())
	if len(p.Contributions) == 0 {
		b.WriteString("It brings no recipes or skills.\n\n")
		return
	}
	b.WriteString("### Recipes and skills — full text\n\n")
	prev := map[string]pkgcheck.Contribution{}
	if v.PrevPackage != nil {
		for _, c := range v.PrevPackage.Contributions {
			prev[c.Kind+":"+c.Path] = c
		}
	}
	for _, c := range p.Contributions {
		fmt.Fprintf(b, "#### %s %s — %s\n\n", c.Kind, code(c.Path), inline(c.Title))
		if c.Kind == "skill" {
			b.WriteString("`SKILL.md`:\n\n")
		}
		block(b, "text", c.Text)
		for _, f := range c.Files {
			if f.Binary {
				fmt.Fprintf(b, "%s — binary, %d bytes, sha256 %s (not shown)\n\n", code(f.Path), f.Size, code(f.SHA256))
				continue
			}
			fmt.Fprintf(b, "%s:\n\n", code(f.Path))
			block(b, "text", f.Text)
		}
		if v.Prev == "" {
			continue
		}
		old, had := prev[c.Kind+":"+c.Path]
		switch {
		case !had:
			fmt.Fprintf(b, "_New in this version._\n\n")
		case old.ReviewText() == c.ReviewText():
			fmt.Fprintf(b, "_Unchanged since %s._\n\n", v.Prev)
		default:
			d, ok := textdiff.Unified(v.Prev+"/"+c.Path, v.Version+"/"+c.Path, old.ReviewText(), c.ReviewText(), 3)
			if !ok {
				fmt.Fprintf(b, "_Changed since %s; too different to diff — read the full text above._\n\n", v.Prev)
			} else {
				fmt.Fprintf(b, "Changes since %s:\n\n", v.Prev)
				block(b, "diff", d)
			}
		}
	}
	if v.PrevPackage != nil {
		for _, c := range v.PrevPackage.Contributions {
			found := false
			for _, n := range p.Contributions {
				if n.Kind == c.Kind && n.Path == c.Path {
					found = true
				}
			}
			if !found {
				fmt.Fprintf(b, "_%s %s was in %s and is gone._\n\n", c.Kind, code(c.Path), inline(v.Prev))
			}
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func scopeLine(scopes []string) string {
	if len(scopes) == 0 {
		return "none"
	}
	var parts []string
	for _, s := range scopes {
		w := ScopeWords[s]
		if w == "" {
			w = "unknown scope"
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", code(s), w))
	}
	return strings.Join(parts, ", ")
}

func approvalLine(v *check.Version) string {
	a := v.Approvals
	var parts []string
	if a.V1 {
		parts = append(parts, "v1 countersign ✓")
	} else {
		parts = append(parts, "no v1 countersign")
	}
	if len(a.Public) > 0 {
		ap := a.Public[0]
		parts = append(parts, fmt.Sprintf("v2 public ✓ (%s, reviewed=%s, by %s at %s)", inline(ap.Class), inline(ap.Reviewed), inline(ap.Approver), inline(ap.ApprovedAt)))
	} else {
		parts = append(parts, "no v2 public approval")
	}
	if len(a.Errors) > 0 {
		parts = append(parts, "✗ "+inline(strings.Join(a.Errors, "; ")))
	}
	return strings.Join(parts, " · ")
}

func prettyJSON(raw []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") != nil {
		return string(raw)
	}
	return buf.String()
}

func setDiff(a, b []string) (added, removed []string) {
	in := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	for _, s := range b {
		if !in(a, s) {
			added = append(added, s)
		}
	}
	for _, s := range a {
		if !in(b, s) {
			removed = append(removed, s)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return
}

func launchList(m pkgcheck.Manifest) []string {
	var out []string
	for k, v := range m.Launch {
		out = append(out, k+" → "+v)
	}
	sort.Strings(out)
	return out
}

func publishList(m pkgcheck.Manifest) []string {
	var out []string
	for _, p := range m.Publish {
		out = append(out, p.Path)
	}
	sort.Strings(out)
	return out
}

// Changes lists what a node's consent screen would call out between two
// versions of a package, in plain words.
func Changes(old, cur *pkgcheck.Package) []string {
	var out []string
	om, nm := old.Manifest, cur.Manifest
	if add, rem := setDiff(om.Scopes, nm.Scopes); len(add)+len(rem) > 0 {
		if len(add) > 0 {
			out = append(out, "**asks for more:** "+scopeLine(add))
		}
		if len(rem) > 0 {
			out = append(out, "no longer asks for: "+strings.Join(rem, ", "))
		}
	}
	if old.Class != cur.Class {
		out = append(out, fmt.Sprintf("**class changed:** %s → %s", old.Class, cur.Class))
	}
	switch ol, nl := launchList(om), launchList(nm); {
	case len(ol) == 0 && len(nl) > 0:
		out = append(out, "**now starts a program** where the previous version ran none: "+inline(strings.Join(nl, ", ")))
	case len(nl) == 0 && len(ol) > 0:
		out = append(out, "no longer starts a program")
	default:
		if add, rem := setDiff(ol, nl); len(add)+len(rem) > 0 {
			out = append(out, "programs: "+inline(fmt.Sprintf("added %v, removed %v", add, rem)))
		}
		for _, f := range cur.Files {
			for _, prog := range nm.Launch {
				if f.Path != prog {
					continue
				}
				if of, ok := oldFile(old, prog); ok && of != f.SHA256 {
					out = append(out, "new build of "+inline(prog))
				}
			}
		}
	}
	if add, rem := setDiff(publishList(om), publishList(nm)); len(add)+len(rem) > 0 {
		if len(add) > 0 {
			out = append(out, "**new public files:** "+inline(strings.Join(add, ", ")))
		}
		if len(rem) > 0 {
			out = append(out, "no longer serves: "+inline(strings.Join(rem, ", ")))
		}
	}
	if add, rem := setDiff(om.UIPages(), nm.UIPages()); len(add)+len(rem) > 0 {
		if len(add) > 0 {
			out = append(out, "dashboard pages added: "+inline(strings.Join(add, "; ")))
		}
		if len(rem) > 0 {
			out = append(out, "dashboard pages removed: "+inline(strings.Join(rem, "; ")))
		}
	}
	if om.EffectivePlacement() != nm.EffectivePlacement() {
		out = append(out, fmt.Sprintf("placement: %s → %s", om.EffectivePlacement(), nm.EffectivePlacement()))
	}
	if om.Sync != nm.Sync {
		out = append(out, fmt.Sprintf("sync: %s → %s", orDash(om.Sync), orDash(nm.Sync)))
	}
	if om.HostRequirement() != nm.HostRequirement() {
		out = append(out, fmt.Sprintf("requires hearthloom: %s → %s", inline(orDash(om.HostRequirement())), inline(orDash(nm.HostRequirement()))))
	}
	if om.Description != nm.Description {
		out = append(out, "the manifest's description changed")
	}
	oc := map[string]string{}
	for _, c := range old.Contributions {
		oc[c.Kind+" "+c.Path] = c.ReviewText()
	}
	nc := map[string]string{}
	for _, c := range cur.Contributions {
		nc[c.Kind+" "+c.Path] = c.ReviewText()
	}
	var keys []string
	for k := range nc {
		keys = append(keys, k)
	}
	for k := range oc {
		if _, ok := nc[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		o, had := oc[k]
		n, has := nc[k]
		switch {
		case !had:
			out = append(out, "**brings a new** "+inline(k))
		case !has:
			out = append(out, "no longer brings "+inline(k))
		case o != n:
			out = append(out, "**text changed:** "+inline(k))
		}
	}
	return out
}

func oldFile(p *pkgcheck.Package, rel string) (string, bool) {
	for _, f := range p.Files {
		if f.Path == rel {
			return f.SHA256, true
		}
	}
	return "", false
}

func other(b *strings.Builder, rep *check.Report) {
	var lines []string
	for _, ch := range rep.Changes {
		if strings.HasSuffix(ch.Path, "/release.json") || strings.HasSuffix(ch.Path, "/approval.json") {
			continue
		}
		lines = append(lines, ch.Path)
	}
	if len(lines) == 0 && len(rep.OtherFiles) == 0 {
		return
	}
	b.WriteString("## Other changes\n\n")
	for _, ch := range rep.Changes {
		if strings.HasSuffix(ch.Path, "/release.json") || strings.HasSuffix(ch.Path, "/approval.json") {
			continue
		}
		switch {
		case ch.Old == nil:
			fmt.Fprintf(b, "%s (new):\n\n", code(ch.Path))
			block(b, "json", string(ch.New))
		case ch.New == nil:
			fmt.Fprintf(b, "%s was deleted.\n\n", code(ch.Path))
		default:
			d, ok := textdiff.Unified("main/"+ch.Path, "this/"+ch.Path, string(ch.Old), string(ch.New), 3)
			if !ok {
				fmt.Fprintf(b, "%s changed (too much to diff).\n\n", code(ch.Path))
				continue
			}
			fmt.Fprintf(b, "%s:\n\n", code(ch.Path))
			block(b, "diff", d)
		}
	}
	if len(rep.OtherFiles) > 0 {
		b.WriteString("Files outside the registry's source changed:\n\n")
		for _, f := range rep.OtherFiles {
			fmt.Fprintf(b, "- %s\n", code(f))
		}
		b.WriteString("\n")
	}
}

// Truncate cuts a summary to at most limit bytes on a line boundary, with
// a note saying where to read the rest.
func Truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	note := "\n\n---\n**The summary was cut here to fit GitHub's limit.** Run `hlreg check` (or `hlreg approve`) locally to read every word.\n"
	cut := s[:max(0, limit-len(note)-64)] // room for a closing fence
	if i := strings.LastIndex(cut, "\n"); i > 0 {
		cut = cut[:i]
	}
	// close a fence left open so the note renders as text
	open := ""
	for _, line := range strings.Split(cut, "\n") {
		run := len(line) - len(strings.TrimLeft(line, "`"))
		switch {
		case open == "" && run >= 3:
			open = line[:run]
		case open != "" && line == open:
			open = ""
		}
	}
	if open != "" {
		cut += "\n" + open + "\n"
	}
	return cut + note
}

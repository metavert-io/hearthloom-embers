// Package pkgcheck inspects an ember package (a zip) without extracting
// it to disk: the archive's safety, the manifest's rules, what the
// package contributes as text, and whether it is text or code.
package pkgcheck

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/names"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// Limits bound what an inspection reads. Zero fields take the defaults.
type Limits struct {
	MaxPackageBytes int64 // the zip itself
	MaxEntries      int
	MaxEntryBytes   int64 // one entry, inflated
	MaxTotalBytes   int64 // every entry, inflated
}

// DefaultLimits are generous for a program built for four platforms and
// tight against an archive built to exhaust the checker.
var DefaultLimits = Limits{
	MaxPackageBytes: 128 << 20,
	MaxEntries:      5000,
	MaxEntryBytes:   96 << 20,
	MaxTotalBytes:   256 << 20,
}

// Contribution limits (the node's own, hearthloom-daemon plugins.rs) and
// the registry's limit on text a reviewer must read.
const (
	MaxContributions  = 50
	ContributionBytes = 64 << 10
	SkillFiles        = 200
	SkillBytes        = 16 << 20
	MaxReviewText     = 1 << 20
	maxPathLen        = 512
)

// AllowedScopes are the scopes this registry lists embers with. A node
// accepts more (mail.watch, mail.draft, calendar.availability); this
// registry doesn't list those yet.
var AllowedScopes = []string{"read", "ingest", "notify"}

// ManifestNames are the manifest file names a node reads, in its order.
var ManifestNames = []string{"hearthember.json", "hearthplugin.json"}

// File is one regular file in the package, relative to the package root.
type File struct {
	Path   string
	Size   int64
	Exec   bool
	SHA256 string
	data   []byte
}

// SkillFile is one file of a contributed skill.
type SkillFile struct {
	Path   string
	Size   int64
	SHA256 string
	Text   string // empty for a binary file
	Binary bool
}

// Contribution is one recipe or skill, with everything a reviewer reads.
type Contribution struct {
	Kind  string // recipe | skill
	Path  string
	Title string
	Text  string      // the recipe, or the skill's SKILL.md
	Files []SkillFile // a skill's other files
}

// ReviewText is the whole text a reviewer reads for this item, the form
// diffs compare: the recipe, or SKILL.md followed by each other file.
func (c Contribution) ReviewText() string {
	if c.Kind != "skill" || len(c.Files) == 0 {
		return c.Text
	}
	var b strings.Builder
	b.WriteString(c.Text)
	for _, f := range c.Files {
		if f.Binary {
			fmt.Fprintf(&b, "\n\n===== %s (binary, %d bytes, sha256 %s) =====\n", f.Path, f.Size, f.SHA256)
			continue
		}
		fmt.Fprintf(&b, "\n\n===== %s =====\n%s", f.Path, f.Text)
	}
	return b.String()
}

// Manifest is the part of hearthember.json the registry checks. Unknown
// fields are allowed (a node ignores them) and listed as warnings.
type Manifest struct {
	Protocol    int               `json:"protocol"`
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Publisher   string            `json:"publisher"`
	Description string            `json:"description"`
	Scopes      []string          `json:"scopes"`
	Launch      map[string]string `json:"launch"`
	Sync        string            `json:"sync"`
	LocalOnly   bool              `json:"localOnly"`
	Placement   string            `json:"placement"`
	Runner      string            `json:"runner"`
	Requires    json.RawMessage   `json:"requires"`
	Config      json.RawMessage   `json:"config"`
	UI          json.RawMessage   `json:"ui"`
	Publish     []PublishEntry    `json:"publish"`
	Contributes Contributes       `json:"contributes"`
	Tools       json.RawMessage   `json:"tools"`
}

// PublishEntry is a public file the ember serves.
type PublishEntry struct {
	Path string `json:"path"`
	File string `json:"file"`
	Type string `json:"type"`
}

// Contributes names recipes and skills by path.
type Contributes struct {
	Recipes []ContributionPath `json:"recipes"`
	Skills  []ContributionPath `json:"skills"`
	Tools   json.RawMessage    `json:"tools"`
}

// ContributionPath is one item of `contributes`.
type ContributionPath struct {
	Path string `json:"path"`
}

var knownManifestFields = map[string]bool{
	"protocol": true, "name": true, "version": true, "publisher": true, "description": true,
	"scopes": true, "launch": true, "sync": true, "localOnly": true, "placement": true,
	"runner": true, "requires": true, "config": true, "ui": true, "publish": true,
	"contributes": true, "tools": true, "signature": true,
}

// Placement is the effective placement (placement > localOnly > any).
func (m Manifest) EffectivePlacement() string {
	switch {
	case m.Placement != "":
		return m.Placement
	case m.LocalOnly:
		return "local"
	}
	return "any"
}

// HostRequirement is requires.host, or "".
func (m Manifest) HostRequirement() string {
	var r struct {
		Host string `json:"host"`
	}
	if present(m.Requires) {
		_ = json.Unmarshal(m.Requires, &r)
	}
	return r.Host
}

// UIPages lists every page the ui block names, as "where: label → page".
func (m Manifest) UIPages() []string {
	if !present(m.UI) {
		return nil
	}
	var ui map[string]json.RawMessage
	if json.Unmarshal(m.UI, &ui) != nil {
		return []string{"(ui block that isn't an object)"}
	}
	var out []string
	keys := make([]string, 0, len(ui))
	for k := range ui {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type entry struct {
		Label string `json:"label"`
		Page  string `json:"page"`
	}
	for _, k := range keys {
		var one entry
		var many []entry
		if json.Unmarshal(ui[k], &many) == nil {
			for _, e := range many {
				out = append(out, fmt.Sprintf("%s: %s → %s", k, e.Label, e.Page))
			}
		} else if json.Unmarshal(ui[k], &one) == nil {
			out = append(out, fmt.Sprintf("%s: %s → %s", k, one.Label, one.Page))
		}
	}
	return out
}

func present(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null"
}

// Package is the result of an inspection. Errors make the package
// unacceptable; warnings are shown to the reviewer.
type Package struct {
	SHA256        string
	Size          int64
	Root          string // "" or "<folder>/" when the zip nests one folder
	ManifestName  string
	ManifestRaw   []byte
	Manifest      Manifest
	Files         []File
	Contributions []Contribution
	Class         string   // text | code
	CodeReasons   []string // why it is code
	Errors        []string
	Warnings      []string
	files         map[string]*File
	dirs          map[string]bool
}

func (p *Package) errf(format string, a ...any) {
	p.Errors = append(p.Errors, fmt.Sprintf(format, a...))
}
func (p *Package) warnf(format string, a ...any) {
	p.Warnings = append(p.Warnings, fmt.Sprintf(format, a...))
}

// OK says whether the inspection found no errors.
func (p *Package) OK() bool { return len(p.Errors) == 0 }

// Inspect reads a package zip. It never extracts to disk and never
// trusts a header's sizes: every entry is inflated through a limit.
func Inspect(data []byte, lim Limits) *Package {
	if lim.MaxPackageBytes == 0 {
		lim = DefaultLimits
	}
	p := &Package{SHA256: sig.SHA256Hex(data), Size: int64(len(data)), files: map[string]*File{}, dirs: map[string]bool{}}
	if int64(len(data)) > lim.MaxPackageBytes {
		p.errf("the package is %d bytes; the most this registry takes is %d", len(data), lim.MaxPackageBytes)
		return p
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if errors.Is(err, zip.ErrInsecurePath) && zr != nil {
		err = nil // each name is judged below, with a reason
	}
	if err != nil {
		p.errf("not a readable zip: %v", err)
		return p
	}
	if len(zr.File) > lim.MaxEntries {
		p.errf("the zip has %d entries; the most this registry takes is %d", len(zr.File), lim.MaxEntries)
		return p
	}
	if len(zr.File) == 0 {
		p.errf("the zip is empty")
		return p
	}
	var total int64
	folded := map[string]string{}
	var all []string
	for _, f := range zr.File {
		name := f.Name
		isDir := strings.HasSuffix(name, "/")
		clean := strings.TrimSuffix(name, "/")
		if why := badEntryName(name); why != "" {
			p.errf("zip entry %q: %s", printable(name), why)
			continue
		}
		low := strings.ToLower(clean)
		if prev, dup := folded[low]; dup {
			p.errf("zip entry %q: another entry has the same name%s (%q)", name, map[bool]string{true: "", false: " apart from case"}[prev == clean], prev)
			continue
		}
		folded[low] = clean
		if f.Flags&0x1 != 0 {
			p.errf("zip entry %q is encrypted", name)
			continue
		}
		mode := f.Mode()
		switch {
		case mode&fs.ModeSymlink != 0:
			p.errf("zip entry %q is a symbolic link; a package carries plain files only", name)
			continue
		case mode&(fs.ModeDevice|fs.ModeCharDevice|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeIrregular) != 0:
			p.errf("zip entry %q is a special file", name)
			continue
		case isDir != mode.IsDir() && !(isDir && f.UncompressedSize64 == 0):
			p.errf("zip entry %q: its name and its type disagree about being a folder", name)
			continue
		}
		all = append(all, clean)
		if isDir {
			p.dirs[clean] = true
			continue
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			p.errf("zip entry %q uses compression method %d; only stored and deflated entries are read", name, f.Method)
			continue
		}
		rc, err := f.Open()
		if err != nil {
			p.errf("zip entry %q can't be read: %v", name, err)
			continue
		}
		body, err := io.ReadAll(io.LimitReader(rc, lim.MaxEntryBytes+1))
		rc.Close()
		if err != nil {
			p.errf("zip entry %q can't be read: %v", name, err)
			continue
		}
		if int64(len(body)) > lim.MaxEntryBytes {
			p.errf("zip entry %q inflates past %d bytes", name, lim.MaxEntryBytes)
			return p
		}
		if uint64(len(body)) != f.UncompressedSize64 {
			p.errf("zip entry %q: its header says %d bytes, it holds %d", name, f.UncompressedSize64, len(body))
			continue
		}
		total += int64(len(body))
		if total > lim.MaxTotalBytes {
			p.errf("the package inflates past %d bytes", lim.MaxTotalBytes)
			return p
		}
		file := &File{Path: clean, Size: int64(len(body)), Exec: mode&0o111 != 0, SHA256: sig.SHA256Hex(body), data: body}
		p.Files = append(p.Files, *file)
		p.files[clean] = file
	}
	// a file may not also be a folder, nor sit where a folder's path runs through it
	for _, a := range all {
		for dir := path.Dir(a); dir != "."; dir = path.Dir(dir) {
			if _, isFile := p.files[dir]; isFile {
				p.errf("%q is both a file and a folder in the zip", dir)
			}
			p.dirs[dir] = true
		}
	}
	if !p.OK() {
		return p
	}
	p.findRoot()
	if !p.OK() {
		return p
	}
	p.readManifest()
	if !p.OK() {
		return p
	}
	p.checkManifest()
	p.readContributions()
	p.classify()
	return p
}

// badEntryName says why a zip entry name can't be extracted safely and
// read the same everywhere, or "".
func badEntryName(name string) string {
	switch {
	case name == "" || name == "/":
		return "empty name"
	case !utf8.ValidString(name):
		return "the name isn't UTF-8"
	case len(name) > maxPathLen:
		return "the name is too long"
	case strings.HasPrefix(name, "/"):
		return "an absolute path"
	case strings.Contains(name, "\\"):
		return "a backslash in the path"
	case len(name) >= 2 && name[1] == ':':
		return "a drive letter in the path"
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || unseen(r) != "" {
			return "a control or invisible character in the name"
		}
	}
	for _, seg := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		switch seg {
		case "":
			return "an empty path segment"
		case ".", "..":
			return "a . or .. path segment"
		}
	}
	return ""
}

func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// findRoot finds the manifest at the zip's root, or inside the one folder
// that holds everything (a node also accepts that shape).
func (p *Package) findRoot() {
	hasRoot := func(prefix string) []string {
		var found []string
		for _, n := range ManifestNames {
			if _, ok := p.files[prefix+n]; ok {
				found = append(found, n)
			}
		}
		return found
	}
	found := hasRoot("")
	if len(found) == 0 {
		tops := map[string]bool{}
		for f := range p.files {
			top, _, nested := strings.Cut(f, "/")
			if !nested {
				tops["\x00file"] = true
			}
			tops[top] = true
		}
		for d := range p.dirs {
			top, _, _ := strings.Cut(d, "/")
			tops[top] = true
		}
		if len(tops) == 1 {
			for t := range tops {
				if t != "\x00file" {
					p.Root = t + "/"
				}
			}
			found = hasRoot(p.Root)
		}
	}
	switch len(found) {
	case 0:
		p.errf("no hearthember.json at the zip's root (or inside one folder that holds everything)")
		return
	case 2:
		p.errf("the package carries both hearthember.json and hearthplugin.json; keep only hearthember.json")
		return
	}
	p.ManifestName = found[0]
	if p.Root != "" {
		// re-key everything relative to the root
		for i := range p.Files {
			p.Files[i].Path = strings.TrimPrefix(p.Files[i].Path, p.Root)
		}
		dirs := map[string]bool{}
		for d := range p.dirs {
			if r := strings.TrimPrefix(d+"/", p.Root); r != "" {
				dirs[strings.TrimSuffix(r, "/")] = true
			}
		}
		p.dirs = dirs
	}
	sort.Slice(p.Files, func(i, j int) bool { return p.Files[i].Path < p.Files[j].Path })
	p.files = map[string]*File{}
	for i := range p.Files {
		p.files[p.Files[i].Path] = &p.Files[i]
	}
	for _, f := range p.Files {
		if strings.HasPrefix(path.Base(f.Path), ".") || strings.HasPrefix(f.Path, "__MACOSX/") {
			p.warnf("hidden file %q in the package", f.Path)
		}
	}
}

func (p *Package) readManifest() {
	raw := p.files[p.ManifestName].data
	p.ManifestRaw = raw
	if !utf8.Valid(raw) {
		p.errf("%s isn't UTF-8", p.ManifestName)
		return
	}
	if err := jsonx.Lenient(raw, &p.Manifest); err != nil {
		p.errf("%s doesn't parse as a manifest: %v", p.ManifestName, err)
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) == nil {
		var unknown []string
		for k := range fields {
			if !knownManifestFields[k] {
				unknown = append(unknown, k)
			}
		}
		sort.Strings(unknown)
		for _, k := range unknown {
			p.warnf("the manifest has a field nodes don't read: %q", k)
		}
	}
	if p.ManifestName == "hearthplugin.json" {
		p.warnf("the manifest is named hearthplugin.json; hearthember.json is the current name")
	}
}

// cleanRel is the node's `safe_rel_path` taken as written: relative, no
// leading /, no empty, . or .. segments, no dotfile segments.
func cleanRel(rel string) bool {
	if rel == "" || len(rel) > 512 || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}

func validPublishPath(pth string) bool {
	rest, ok := strings.CutPrefix(pth, "/.well-known/")
	if !ok || len(pth) > 200 || rest == "" {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range seg {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

var knownLaunchKeys = map[string]bool{
	"darwin": true, "linux": true, "aarch64-apple-darwin": true, "x86_64-apple-darwin": true,
	"x86_64-unknown-linux-gnu": true, "aarch64-unknown-linux-gnu": true,
	"x86_64-unknown-linux-musl": true, "aarch64-unknown-linux-musl": true,
}

func (p *Package) checkManifest() {
	m := p.Manifest
	if m.Protocol != 1 {
		p.errf("manifest protocol is %d; this registry lists protocol 1", m.Protocol)
	}
	if err := names.Valid(m.Name); err != nil {
		p.errf("manifest name: %v", err)
	}
	if strings.TrimSpace(m.Version) == "" {
		p.errf("the manifest has no version")
	}
	seen := map[string]bool{}
	for _, s := range m.Scopes {
		if seen[s] {
			p.errf("the manifest asks for the scope %q twice", s)
		}
		seen[s] = true
		if !contains(AllowedScopes, s) {
			p.errf("the manifest asks for the scope %q; this registry lists embers asking only for %s", s, strings.Join(AllowedScopes, ", "))
		}
	}
	launchKeys := make([]string, 0, len(m.Launch))
	for k := range m.Launch {
		launchKeys = append(launchKeys, k)
	}
	sort.Strings(launchKeys)
	for _, k := range launchKeys {
		prog := m.Launch[k]
		if !knownLaunchKeys[k] {
			p.warnf("launch key %q isn't a platform or target triple a node knows", k)
		}
		if !cleanRel(prog) || !strings.HasPrefix(prog, "bin/") {
			p.errf("launch %s: %q must be a plain path under bin/", k, prog)
			continue
		}
		f, ok := p.files[prog]
		if !ok {
			p.errf("launch %s: %q isn't in the package", k, prog)
			continue
		}
		if !f.Exec {
			p.warnf("launch %s: %q isn't marked executable in the zip", k, prog)
		}
	}
	if m.Sync != "" && m.Sync != "mirror" && m.Sync != "local-only" {
		p.errf(`sync must be "mirror" or "local-only"`)
	}
	if m.Placement != "" && m.Placement != "local" && m.Placement != "cloud" && m.Placement != "any" {
		p.errf(`placement must be "local", "cloud" or "any"`)
	}
	if m.Runner != "" && m.Runner != "single" && m.Runner != "per-node" {
		p.errf(`runner must be "single" or "per-node"`)
	}
	if present(m.Requires) {
		var r map[string]any
		if json.Unmarshal(m.Requires, &r) != nil {
			p.errf("requires must be an object")
		} else if h, ok := r["host"]; ok {
			if s, ok := h.(string); !ok || strings.TrimSpace(s) == "" {
				p.errf(`requires.host must be a version range like ">=0.5.102"`)
			}
		}
	}
	if present(m.Config) {
		var items []map[string]any
		if json.Unmarshal(m.Config, &items) != nil {
			p.errf("config must be an array of settings")
		}
		for _, it := range items {
			key, _ := it["key"].(string)
			if !validKey(key) || strings.HasPrefix(key, "__") {
				p.errf("config keys are [a-z0-9_] (got %q)", key)
			}
			if t, ok := it["type"]; ok {
				if ts, _ := t.(string); !contains([]string{"string", "number", "boolean", "list"}, ts) {
					p.errf("config %q: type must be string, number, boolean or list", key)
				}
			}
		}
	}
	pubSeen := map[string]bool{}
	for _, e := range m.Publish {
		if !validPublishPath(e.Path) {
			p.errf("publish path %q must be a clean address under /.well-known/", e.Path)
		}
		if !cleanRel(e.File) {
			p.errf("publish file %q must be a clean path in the ember's data store", e.File)
		}
		if pubSeen[e.Path] {
			p.errf("%q is published twice", e.Path)
		}
		pubSeen[e.Path] = true
	}
	if present(m.UI) {
		for _, pg := range uiPageFiles(m.UI) {
			if _, ok := p.files["ui/"+pg]; !ok {
				p.warnf("ui page %q isn't in the package's ui/ folder", pg)
			}
		}
	}
}

func uiPageFiles(raw json.RawMessage) []string {
	var ui map[string]json.RawMessage
	if json.Unmarshal(raw, &ui) != nil {
		return nil
	}
	type entry struct {
		Page string `json:"page"`
	}
	var out []string
	for _, v := range ui {
		var one entry
		var many []entry
		if json.Unmarshal(v, &many) == nil {
			for _, e := range many {
				if e.Page != "" {
					out = append(out, e.Page)
				}
			}
		} else if json.Unmarshal(v, &one) == nil && one.Page != "" {
			out = append(out, one.Page)
		}
	}
	sort.Strings(out)
	return out
}

// readContributions reads every recipe and skill whole, with the node's
// limits and the registry's text checks.
func (p *Package) readContributions() {
	c := p.Manifest.Contributes
	if n := len(c.Recipes) + len(c.Skills); n > MaxContributions {
		p.errf("an ember contributes at most %d recipes and skills (this one names %d)", MaxContributions, n)
		return
	}
	reviewTotal := 0
	textOf := func(label, rel string, b []byte) (string, bool) {
		if len(b) > ContributionBytes {
			p.errf("%s %s is %d bytes; the most is %d", label, rel, len(b), ContributionBytes)
			return "", false
		}
		if probs := CheckText(b); len(probs) > 0 {
			for _, pr := range probs {
				p.errf("%s %s, %s", label, rel, pr)
			}
			return "", false
		}
		s := string(b)
		if strings.Contains(s, "<!--") {
			p.warnf("%s %s holds an HTML comment (hidden when the text is rendered; the full text below shows it)", label, rel)
		}
		reviewTotal += len(b)
		return s, true
	}
	seenPaths := map[string]bool{}
	for _, r := range c.Recipes {
		rel := r.Path
		if seenPaths[rel] {
			p.errf("contributes names %q twice", rel)
			continue
		}
		seenPaths[rel] = true
		if !cleanRel(rel) {
			p.errf("contributes names %q: a path inside the package, no leading /, no . or .. parts", rel)
			continue
		}
		f, ok := p.files[rel]
		if !ok {
			p.errf("the recipe %s isn't a file in the package", rel)
			continue
		}
		text, ok := textOf("recipe", rel, f.data)
		if !ok {
			continue
		}
		if _, err := ParseRecipe(text); err != nil {
			p.errf("the recipe %s can't be read: %v", rel, err)
		}
		stem := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
		title := strings.NewReplacer("-", " ", "_", " ").Replace(stem)
		p.Contributions = append(p.Contributions, Contribution{Kind: "recipe", Path: rel, Title: title, Text: text})
	}
	for _, s := range c.Skills {
		rel := s.Path
		if seenPaths[rel] {
			p.errf("contributes names %q twice", rel)
			continue
		}
		seenPaths[rel] = true
		if !cleanRel(rel) {
			p.errf("contributes names %q: a path inside the package, no leading /, no . or .. parts", rel)
			continue
		}
		if !p.dirs[rel] {
			p.errf("the skill %s isn't a folder in the package", rel)
			continue
		}
		md, ok := p.files[rel+"/SKILL.md"]
		if !ok {
			p.errf("the skill %s has no SKILL.md", rel)
			continue
		}
		text, ok := textOf("skill", rel+"/SKILL.md", md.data)
		if !ok {
			continue
		}
		name, desc := frontMatter(text)
		if name == "" {
			p.errf("the skill %s: SKILL.md opens with a --- front matter block naming `name`", rel)
			continue
		}
		if desc == "" {
			p.errf("the skill %s: SKILL.md's front matter has no `description`", rel)
			continue
		}
		var files []SkillFile
		var count int
		var bytesIn int64
		for _, f := range p.Files {
			sub, ok := strings.CutPrefix(f.Path, rel+"/")
			if !ok {
				continue
			}
			count++
			bytesIn += f.Size
			if sub == "SKILL.md" {
				continue
			}
			sf := SkillFile{Path: sub, Size: f.Size, SHA256: f.SHA256}
			switch {
			case utf8.Valid(f.data) && !bytes.ContainsRune(f.data, 0):
				t, ok := textOf("skill file", rel+"/"+sub, f.data)
				if !ok {
					continue
				}
				sf.Text = t
			case textNamed(sub):
				// an agent reads a .md or .txt as text whatever its bytes, so it must pass the text checks
				p.errf("skill file %s/%s has a text file's name but isn't plain UTF-8 text (or holds a NUL byte)", rel, sub)
				continue
			default:
				sf.Binary = true
				p.warnf("the skill %s carries a binary file %s (%d bytes) that can't be read as text", rel, sub, f.Size)
			}
			files = append(files, sf)
		}
		if count > SkillFiles || bytesIn > SkillBytes {
			p.errf("the skill %s holds more than %d files or %d MB", rel, SkillFiles, SkillBytes>>20)
			continue
		}
		p.Contributions = append(p.Contributions, Contribution{Kind: "skill", Path: rel, Title: name, Text: text, Files: files})
	}
	if reviewTotal > MaxReviewText {
		p.errf("the package's recipes and skills hold %d bytes of text; the most a review takes is %d", reviewTotal, MaxReviewText)
	}
}

// frontMatter reads `name` and `description` from SKILL.md's front matter
// the way a node does.
func frontMatter(text string) (name, desc string) {
	rest, ok := strings.CutPrefix(text, "---")
	if !ok {
		return "", ""
	}
	front, _, ok := strings.Cut(rest, "\n---")
	if !ok {
		return "", ""
	}
	field := func(k string) string {
		for _, l := range strings.Split(front, "\n") {
			l = strings.TrimSpace(l)
			if v, ok := strings.CutPrefix(l, k); ok {
				if v, ok := strings.CutPrefix(v, ":"); ok {
					return strings.Trim(strings.TrimSpace(v), `"`)
				}
			}
		}
		return ""
	}
	return field("name"), field("description")
}

// textExts are the extensions an agent reads as text; a file named so,
// or with no extension at all, must be plain UTF-8 to be listed.
var textExts = map[string]bool{
	"md": true, "markdown": true, "mdx": true, "txt": true, "text": true, "rst": true, "adoc": true,
	"json": true, "jsonl": true, "yaml": true, "yml": true, "toml": true, "ini": true, "cfg": true,
	"conf": true, "csv": true, "tsv": true, "xml": true, "html": true, "htm": true, "css": true,
	"svg": true, "tex": true, "prompt": true,
}

func textNamed(rel string) bool {
	base := path.Base(rel)
	dot := strings.LastIndex(base, ".")
	if dot <= 0 {
		return true // README, LICENSE, a dotfile: read as text
	}
	return textExts[strings.ToLower(base[dot+1:])]
}

var codeExts = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "fish": true, "py": true, "js": true, "mjs": true, "cjs": true,
	"ts": true, "rb": true, "pl": true, "php": true, "ps1": true, "bat": true, "cmd": true, "exe": true,
	"bin": true, "so": true, "dylib": true, "dll": true, "jar": true, "app": true, "command": true,
}

// classify decides text or code: text means no program, no dashboard
// pages, no public files, no tools, and no skill that carries anything
// that runs (a scripts/ folder, an executable file, a program or script
// by its extension) — the node's knowledge-only rule, plus tools.
func (p *Package) classify() {
	m := p.Manifest
	var why []string
	if len(m.Launch) > 0 {
		var progs []string
		for k, v := range m.Launch {
			progs = append(progs, v+" ("+k+")")
		}
		sort.Strings(progs)
		why = append(why, "starts a program: "+strings.Join(progs, ", "))
	}
	if present(m.UI) {
		why = append(why, "shows dashboard pages")
	}
	if len(m.Publish) > 0 {
		why = append(why, "serves public files under /.well-known/")
	}
	if present(m.Tools) || present(m.Contributes.Tools) {
		why = append(why, "brings tools")
	}
	for _, s := range m.Contributes.Skills {
		for _, f := range p.Files {
			sub, ok := strings.CutPrefix(f.Path, s.Path+"/")
			if !ok {
				continue
			}
			ext := strings.ToLower(strings.TrimPrefix(path.Ext(sub), "."))
			low := strings.ToLower(sub) // Scripts/ is scripts/ on a disk that ignores case
			if strings.HasPrefix(low, "scripts/") || strings.Contains(low, "/scripts/") || f.Exec || codeExts[ext] {
				why = append(why, fmt.Sprintf("the skill %s carries something that runs (%s)", s.Path, sub))
				break
			}
		}
	}
	p.CodeReasons = why
	if len(why) == 0 {
		p.Class = "text"
		if len(m.Scopes) > 0 {
			p.warnf("a text-only ember needs no scopes, but this one asks for %s", strings.Join(m.Scopes, ", "))
		}
	} else {
		p.Class = "code"
	}
}

// FileData returns a file's bytes (relative to the package root).
func (p *Package) FileData(rel string) ([]byte, bool) {
	f, ok := p.files[rel]
	if !ok {
		return nil, false
	}
	return f.data, true
}

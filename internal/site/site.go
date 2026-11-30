// Package site writes the static site: the protocol files nodes read
// under registry/v1/, the packages under packages/, the discovery
// document, and the pages people read. It signs nothing; the snapshot is
// signed afterwards (Snapshot).
package site

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
	"github.com/metavert-io/hearthloom-embers/internal/pkgcheck"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/semver"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// API is where the read API lives, under the site's root.
const API = "registry/v1"

// marker marks a folder this tool built, so a rebuild may clear it.
const marker = ".hlreg-site"

// Contrib is one item of an index entry's `contributes`.
type Contrib struct {
	Path  string `json:"path"`
	Title string `json:"title"`
}

// Contributes is an index entry's `contributes`.
type Contributes struct {
	Recipes []Contrib `json:"recipes"`
	Skills  []Contrib `json:"skills"`
}

// EmberSummary is an index entry (protocol §2).
type EmberSummary struct {
	Name          string       `json:"name"`
	DisplayName   string       `json:"displayName"`
	Description   string       `json:"description"`
	Publisher     string       `json:"publisher"`
	LatestVersion string       `json:"latestVersion"`
	CloudEligible bool         `json:"cloudEligible"`
	Tags          []string     `json:"tags,omitempty"`
	Homepage      string       `json:"homepage,omitempty"`
	SourceURL     string       `json:"sourceUrl,omitempty"`
	Status        string       `json:"status"`
	UpdatedAt     string       `json:"updatedAt"`
	Contributes   *Contributes `json:"contributes,omitempty"`
	KnowledgeOnly bool         `json:"knowledgeOnly"`
	Class         string       `json:"class"`
	License       string       `json:"license,omitempty"`
}

// VersionSummary is one entry of an ember page's versions.
type VersionSummary struct {
	Version        string   `json:"version"`
	Scopes         []string `json:"scopes"`
	ArtifactSHA256 string   `json:"artifactSha256"`
	ArtifactSize   int64    `json:"artifactSize"`
	Countersigned  bool     `json:"countersigned"`
	PublishedAt    string   `json:"publishedAt"`
	Class          string   `json:"class"`
	Yanked         bool     `json:"yanked,omitempty"`
}

// VersionRecord is the version record (protocol §2).
type VersionRecord struct {
	Name           string                `json:"name"`
	Version        string                `json:"version"`
	Protocol       int                   `json:"protocol"`
	Scopes         []string              `json:"scopes"`
	Publisher      string                `json:"publisher"`
	Manifest       json.RawMessage       `json:"manifest"`
	ArtifactSHA256 string                `json:"artifactSha256"`
	ArtifactSize   int64                 `json:"artifactSize"`
	Signature      registry.Signature    `json:"signature"`
	Countersign    *registry.Countersign `json:"countersign"`
	Download       string                `json:"download"`
	PublishedAt    string                `json:"publishedAt"`
	Approvals      []registry.Approval   `json:"approvals"`
	Class          string                `json:"class"`
	Source         registry.Source       `json:"source"`
	Yanked         bool                  `json:"yanked,omitempty"`
}

// Discovery is /.well-known/hearth-registry (protocol §1).
type Discovery struct {
	Registry       string      `json:"registry"`
	Protocol       int         `json:"protocol"`
	APIVersion     string      `json:"apiVersion"`
	Base           string      `json:"base"`
	SignatureAlg   string      `json:"signatureAlg"`
	ReleasePayload string      `json:"releasePayload"`
	CounterSign    CounterSign `json:"counterSign"`
	Keys           string      `json:"keys"`
	Snapshot       string      `json:"snapshot"`
	Revocations    string      `json:"revocations,omitempty"`
	Static         bool        `json:"static"`
	Policy         string      `json:"policy"`
	Security       string      `json:"security"`
}

// CounterSign is discovery's v1 approval key.
type CounterSign struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
}

// Options say what to build.
type Options struct {
	RepoDir     string
	OutDir      string
	PackagesDir string
}

// Listed is one listed version with what the pages need.
type Listed struct {
	V       *check.Version
	Record  VersionRecord
	Package *pkgcheck.Package
	Yanked  bool
}

// Ember is one ember as the site shows it.
type Ember struct {
	Meta      registry.Ember
	Summary   EmberSummary
	Versions  []*Listed // newest first
	Latest    *Listed
	Publisher *registry.Publisher
}

// Model is everything the site is built from.
type Model struct {
	Config    registry.Config
	Keys      *registry.KeysPayload
	Embers    []*Ember
	Removed   []registry.Removal
	Report    *check.Report
	HasRevoc  bool
	Unlisted  []string // name@version not listed, with why
	Discovery Discovery
}

// Load checks the repository (every package inspected, from the package
// folder only) and works out what is listed. It refuses to go on when the
// check finds an error: a site is never built from a registry that
// doesn't check.
func Load(opts check.Options) (*Model, error) {
	opts.InspectAll = true
	rep, err := check.Run(opts)
	if err != nil {
		return nil, err
	}
	if errs := rep.Errors(); len(errs) > 0 {
		var lines []string
		for _, e := range errs {
			lines = append(lines, fmt.Sprintf("  %s: %s", e.File, e.Message))
		}
		return nil, fmt.Errorf("the registry doesn't check (%d error(s)):\n%s", len(errs), strings.Join(lines, "\n"))
	}
	if rep.Keys == nil {
		return nil, registry.ErrNoKeys
	}
	head := rep.Head
	cfg := head.Config
	cs, err := cfg.CounterSignKey(rep.Keys)
	if err != nil {
		return nil, err
	}
	m := &Model{Config: cfg, Keys: rep.Keys, Report: rep, Removed: head.Removed.Entries, HasRevoc: head.RevocationsRaw != nil}
	base := cfg.URL + "/" + API
	m.Discovery = Discovery{
		Registry: cfg.Registry, Protocol: 1, APIVersion: "v1", Base: base,
		SignatureAlg: sig.Alg, ReleasePayload: sig.ReleaseV1,
		CounterSign: CounterSign{KeyID: cs.KeyID, PublicKey: cs.PublicKey},
		Keys:        base + "/keys.json", Snapshot: base + "/snapshot.json",
		Static: true, Policy: cfg.URL + "/terms/", Security: cfg.URL + "/security/",
	}
	if m.HasRevoc {
		m.Discovery.Revocations = base + "/revocations.json"
	}
	byName := map[string][]*check.Version{}
	for _, v := range rep.Versions {
		byName[v.Name] = append(byName[v.Name], v)
	}
	for _, name := range head.EmberNames() {
		e := head.Embers[name]
		em := &Ember{Meta: e.Meta, Publisher: head.Publishers[e.Meta.Publisher]}
		for _, v := range byName[name] {
			if !v.Listable {
				why := "not approved"
				switch {
				case v.Removal != nil && v.Removal.Action == "blocked":
					why = "blocked"
				case v.PackageErr != "":
					why = "its package couldn't be fetched"
				}
				m.Unlisted = append(m.Unlisted, fmt.Sprintf("%s@%s (%s)", v.Name, v.Version, why))
				continue
			}
			em.Versions = append(em.Versions, listed(cfg, v))
		}
		sort.Slice(em.Versions, func(i, j int) bool { return semver.Less(em.Versions[j].V.Version, em.Versions[i].V.Version) })
		em.Latest = latest(em.Versions)
		if em.Latest == nil {
			continue // nothing installable: not in the index, no ember page
		}
		em.Summary = summary(em)
		m.Embers = append(m.Embers, em)
	}
	return m, nil
}

func listed(cfg registry.Config, v *check.Version) *Listed {
	rel := v.Release
	// a version is published when the registry approves it
	published := v.PublishedAt()
	var cs *registry.Countersign
	if v.Approvals.V1Current && v.ApprovalFile != nil {
		cs = v.ApprovalFile.Countersign
	}
	l := &Listed{V: v, Package: v.Package, Yanked: v.Removal != nil && v.Removal.Action == "yanked"}
	l.Record = VersionRecord{
		Name: rel.Name, Version: rel.Version, Protocol: rel.Protocol, Scopes: nonNil(rel.Scopes),
		Publisher: rel.Publisher, Manifest: json.RawMessage(v.Package.ManifestRaw),
		ArtifactSHA256: rel.ArtifactSHA256, ArtifactSize: rel.ArtifactSize,
		Signature: rel.Signature, Countersign: cs,
		Download:    cfg.URL + "/packages/" + rel.ArtifactSHA256 + ".zip",
		PublishedAt: published, Approvals: v.Approvals.Public, Class: v.Package.Class,
		Source: rel.Source, Yanked: l.Yanked,
	}
	return l
}

// latest is the highest listed version that isn't yanked, preferring a
// release over a pre-release.
func latest(vs []*Listed) *Listed {
	var best, bestPre *Listed
	for _, l := range vs {
		if l.Yanked {
			continue
		}
		pv, err := semver.Parse(l.V.Version)
		if err != nil {
			continue
		}
		if pv.Prerelease() {
			if bestPre == nil || semver.Less(bestPre.V.Version, l.V.Version) {
				bestPre = l
			}
			continue
		}
		if best == nil || semver.Less(best.V.Version, l.V.Version) {
			best = l
		}
	}
	if best != nil {
		return best
	}
	return bestPre
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func summary(em *Ember) EmberSummary {
	l := em.Latest
	s := EmberSummary{
		Name: em.Meta.Name, DisplayName: em.Meta.DisplayName, Description: em.Meta.Description,
		Publisher: em.Meta.Publisher, LatestVersion: l.V.Version, CloudEligible: false,
		Tags: em.Meta.Tags, Homepage: em.Meta.Homepage, SourceURL: em.Meta.SourceURL,
		Status: "listed", KnowledgeOnly: l.Package.Class == "text", Class: l.Package.Class,
		License: em.Meta.License,
	}
	for _, v := range em.Versions {
		if v.Record.PublishedAt > s.UpdatedAt {
			s.UpdatedAt = v.Record.PublishedAt
		}
	}
	if len(l.Package.Contributions) > 0 {
		c := &Contributes{Recipes: []Contrib{}, Skills: []Contrib{}}
		for _, it := range l.Package.Contributions {
			if it.Kind == "recipe" {
				c.Recipes = append(c.Recipes, Contrib{Path: it.Path, Title: it.Title})
			} else {
				c.Skills = append(c.Skills, Contrib{Path: it.Path, Title: it.Title})
			}
		}
		s.Contributes = c
	}
	return s
}

// Build writes the site.
func Build(opts Options, m *Model) error {
	if err := prepareOut(opts.OutDir); err != nil {
		return err
	}
	w := &writer{root: opts.OutDir}
	w.raw(".nojekyll", nil)
	w.raw(marker, []byte("built by hlreg\n"))
	if u, err := url.Parse(m.Config.URL); err == nil && u.Hostname() != "" && !isLocal(u.Hostname()) {
		w.raw("CNAME", []byte(u.Hostname()+"\n"))
	}
	w.json(".well-known/hearth-registry", m.Discovery)
	index := struct {
		Embers []EmberSummary `json:"embers"`
		Total  int            `json:"total"`
	}{Embers: []EmberSummary{}}
	for _, em := range m.Embers {
		index.Embers = append(index.Embers, em.Summary)
		page := struct {
			Ember    EmberSummary     `json:"ember"`
			Versions []VersionSummary `json:"versions"`
		}{Ember: em.Summary, Versions: []VersionSummary{}}
		for _, l := range em.Versions {
			r := l.Record
			page.Versions = append(page.Versions, VersionSummary{
				Version: r.Version, Scopes: r.Scopes, ArtifactSHA256: r.ArtifactSHA256,
				ArtifactSize: r.ArtifactSize, Countersigned: r.Countersign != nil,
				PublishedAt: r.PublishedAt, Class: r.Class, Yanked: l.Yanked,
			})
			w.json(API+"/embers/"+em.Meta.Name+"/"+r.Version, r)
			if err := w.pkg(opts.PackagesDir, r.ArtifactSHA256); err != nil {
				return err
			}
		}
		// a static host serves the folder's index.html for embers/<name>
		w.json(API+"/embers/"+em.Meta.Name+"/index.html", page)
	}
	index.Total = len(index.Embers)
	w.json(API+"/index", index)
	for _, h := range m.Report.Head.PublisherHandles() {
		w.json(API+"/publishers/"+h, m.Report.Head.Publishers[h])
	}
	w.raw(API+"/keys.json", m.Report.Head.KeysRaw)
	if m.HasRevoc {
		w.raw(API+"/revocations.json", m.Report.Head.RevocationsRaw)
	}
	if w.err != nil {
		return w.err
	}
	return Pages(w, m)
}

func isLocal(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || strings.HasSuffix(host, ".localhost")
}

func prepareOut(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o755)
	}
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
		return fmt.Errorf("%s isn't empty and wasn't built by hlreg: refusing to write into it", dir)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

type writer struct {
	root string
	err  error
}

func (w *writer) raw(rel string, b []byte) {
	if w.err != nil {
		return
	}
	p := filepath.Join(w.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		w.err = err
		return
	}
	w.err = os.WriteFile(p, b, 0o644)
}

func (w *writer) json(rel string, v any) {
	b, err := jsonx.Pretty(v)
	if err != nil {
		w.err = err
		return
	}
	w.raw(rel, b)
}

func (w *writer) pkg(dir, sha string) error {
	if w.err != nil {
		return w.err
	}
	src := filepath.Join(dir, sha+".zip")
	b, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("package %s: %v", sha, err)
	}
	if sig.SHA256Hex(b) != sha {
		return fmt.Errorf("package %s: the file's sha256 doesn't match its name", src)
	}
	w.raw("packages/"+sha+".zip", b)
	return w.err
}

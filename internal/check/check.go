// Package check runs every rule over the registry's source: each file on
// its own, the rules across files (who may change what, names, keys,
// approvals, removals), and each new version's package.
package check

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/fetch"
	"github.com/metavert-io/hearthloom-embers/internal/names"
	"github.com/metavert-io/hearthloom-embers/internal/pkgcheck"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/semver"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// MinAccountAge is how old a GitHub account must be to publish.
const MinAccountAge = 14 * 24 * time.Hour

// Options say what to check.
type Options struct {
	RepoDir          string
	BaseRev          string // a git revision to compare with (a pull request's base); "" for none
	Base             registry.Tree
	Packages         *fetch.Resolver
	InspectAll       bool     // inspect every version's package, not just new and changed ones
	Only             []string // name@version: inspect and review just these (approve)
	RequireApprovals bool     // every listed version must carry valid approvals
	SkipPackages     bool     // inspect no package (hlreg fetch, which is about to download them)
	// UnlistMissing makes a package that can't be got unlist its version
	// (a warning) instead of failing the check: for deploy, where each
	// package was inspected by its pull request's check and one source
	// going away must not stop the rest of the site or its daily re-sign.
	UnlistMissing   bool
	AuthorID        int64 // the pull request author's GitHub numeric id
	AuthorLogin     string
	AuthorCreatedAt string // RFC 3339, when GitHub says the account was made
}

// Version is what the check learned about one version.
type Version struct {
	Name, Version  string
	New, Changed   bool
	Reviewed       bool // its package was inspected for review
	Release        registry.Release
	ApprovalFile   *registry.ApprovalFile
	KeyID          string
	KeyFingerprint string
	SigErr         string
	Package        *pkgcheck.Package
	PackageFrom    string
	PackageErr     string
	Approvals      registry.ApprovalStatus
	Removal        *registry.Removal
	Listable       bool // approved and not blocked
	Prev           string
	PrevPackage    *pkgcheck.Package
	PrevErr        string
}

// Key is name@version.
func (v *Version) Key() string { return v.Name + "@" + v.Version }

// PublishedAt is when the version was published: the earliest of its valid
// public approvals ("" when it has none). Every record nodes read carries
// it as publishedAt.
func (v *Version) PublishedAt() string {
	out := ""
	for _, a := range v.Approvals.Public {
		if out == "" || a.ApprovedAt < out {
			out = a.ApprovedAt
		}
	}
	return out
}

// FileChange is a source file the pull request changed.
type FileChange struct {
	Path     string
	Old, New []byte
}

// Report is the result of a check.
type Report struct {
	Head        *registry.Repo
	Base        *registry.Repo
	Keys        *registry.KeysPayload
	Revocations *registry.RevocationsPayload
	Versions    []*Version
	Problems    []registry.Problem
	Changes     []FileChange // registry source files that differ from the base
	OtherFiles  []string     // other tracked files that differ from the base
	Maintainer  bool
	Notes       []string
}

// Errors and Warnings split the problems.
func (r *Report) Errors() []registry.Problem   { return r.filter(false) }
func (r *Report) Warnings() []registry.Problem { return r.filter(true) }
func (r *Report) filter(w bool) []registry.Problem {
	var out []registry.Problem
	for _, p := range r.Problems {
		if p.Warning == w {
			out = append(out, p)
		}
	}
	return out
}

// Version finds a version in the report.
func (r *Report) Version(name, version string) *Version {
	for _, v := range r.Versions {
		if v.Name == name && v.Version == version {
			return v
		}
	}
	return nil
}

type checker struct {
	opts Options
	rep  *Report
	head *registry.Repo
	base *registry.Repo
}

func (c *checker) errf(file, format string, a ...any) {
	c.rep.Problems = append(c.rep.Problems, registry.Problem{File: file, Message: fmt.Sprintf(format, a...)})
}

func (c *checker) warnf(file, format string, a ...any) {
	c.rep.Problems = append(c.rep.Problems, registry.Problem{File: file, Message: fmt.Sprintf(format, a...), Warning: true})
}

// Run checks the registry.
func Run(opts Options) (*Report, error) {
	tree, err := registry.TreeFromDir(opts.RepoDir)
	if err != nil {
		return nil, err
	}
	head := registry.Parse(tree)
	head.ValidateConfig()
	head.ValidatePublishers()
	head.ValidateEmbers()
	head.ValidateRemoved()
	c := &checker{opts: opts, head: head, rep: &Report{Head: head}}
	c.rep.Problems = append(c.rep.Problems, head.Problems...)
	if opts.Base == nil && opts.BaseRev != "" {
		opts.Base, err = registry.TreeFromGit(opts.RepoDir, opts.BaseRev)
		if err != nil {
			return nil, err
		}
		c.rep.OtherFiles, err = otherChanged(opts.RepoDir, opts.BaseRev)
		if err != nil {
			return nil, err
		}
	}
	if opts.Base != nil {
		c.base = registry.Parse(opts.Base)
		c.rep.Base = c.base
		c.rep.Changes = diffTrees(opts.Base, tree)
	}
	if opts.Packages == nil {
		opts.Packages = &fetch.Resolver{Offline: true}
		c.opts.Packages = opts.Packages
	}
	c.keys()
	c.identity()
	c.names()
	c.versions()
	c.revocations()
	sortProblems(c.rep.Problems)
	return c.rep, nil
}

func otherChanged(dir, rev string) ([]string, error) {
	all, err := registry.ChangedTracked(dir, rev)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range all {
		if !isSource(p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func isSource(p string) bool {
	for _, r := range registry.SourceRoots {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

func diffTrees(base, head registry.Tree) []FileChange {
	seen := map[string]bool{}
	var out []FileChange
	for _, t := range []registry.Tree{base, head} {
		for p := range t {
			if seen[p] {
				continue
			}
			seen[p] = true
			o, n := base[p], head[p]
			if !bytes.Equal(o, n) || (o == nil) != (n == nil) {
				out = append(out, FileChange{Path: p, Old: o, New: n})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func sortProblems(ps []registry.Problem) {
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].Warning != ps[j].Warning {
			return !ps[i].Warning
		}
		return ps[i].File < ps[j].File
	})
}

// trustConfig is the registry.json whose word counts for who may do
// what: the base revision's in a pull request, else the working tree's.
func (c *checker) trustConfig() registry.Config {
	if c.base != nil && c.base.HasConfig {
		return c.base.Config
	}
	return c.head.Config
}

func (c *checker) keys() {
	roots := c.trustConfig().RootKeys
	kp, err := registry.OpenKeys(c.head.KeysRaw, roots, c.head.Config.URL)
	switch {
	case errors.Is(err, registry.ErrNoKeys):
		if c.opts.RequireApprovals {
			c.errf(registry.KeysFile, "%v", err)
		} else {
			c.warnf(registry.KeysFile, "%v; approvals can't be checked until it does", err)
		}
		return
	case err != nil:
		c.errf(registry.KeysFile, "%v", err)
		return
	}
	c.rep.Keys = kp
	if _, err := c.head.Config.CounterSignKey(kp); err != nil {
		c.errf(registry.ConfigFile, "%v", err)
	}
	if exp, err := sig.ParseTime(kp.Expires); err == nil && exp.Sub(registry.Now()) < 30*24*time.Hour {
		c.warnf(registry.KeysFile, "keys.json expires at %s: sign a new one with the root key soon", kp.Expires)
	}
	if c.base != nil && c.base.KeysRaw != nil {
		if bk, err := registry.OpenKeys(c.base.KeysRaw, roots, c.base.Config.URL); err == nil && kp.Version < bk.Version {
			c.errf(registry.KeysFile, "keys.json version went down (%d, was %d)", kp.Version, bk.Version)
		}
	}
	// a pull request that pins other roots is judged by the base's pin
	// above; once merged, deploy judges keys.json by the new pin, so it
	// must verify under that one too
	if c.base != nil && c.base.HasConfig && !sameKeyIDs(c.head.Config.RootKeys, roots) {
		if _, err := registry.OpenKeys(c.head.KeysRaw, c.head.Config.RootKeys, c.head.Config.URL); err != nil {
			c.errf(registry.KeysFile, "registry.json now pins other root keys, and keys.json must verify under them too (as it will once merged): %v", err)
		}
	}
	// the roots registry.json pins must be exactly the roots keys.json lists
	pinned, listed := map[string]bool{}, map[string]bool{}
	for _, k := range c.head.Config.RootKeys {
		pinned[k.KeyID] = true
	}
	for _, k := range kp.Root {
		listed[k.KeyID] = true
		if !pinned[k.KeyID] {
			c.errf(registry.ConfigFile, "rootKeys doesn't pin %s, a root key keys.json lists", k.KeyID)
		}
	}
	for _, k := range c.head.Config.RootKeys {
		if !listed[k.KeyID] {
			c.errf(registry.ConfigFile, "rootKeys pins %s, which keys.json doesn't list as a root (a retired root leaves the pin)", k.KeyID)
		}
	}
}

func sameKeyIDs(a, b []registry.KeyEntry) bool {
	ids := map[string]bool{}
	for _, k := range a {
		ids[k.KeyID] = true
	}
	other := map[string]bool{}
	for _, k := range b {
		if !ids[k.KeyID] {
			return false
		}
		other[k.KeyID] = true
	}
	return len(ids) == len(other)
}

func (c *checker) revocations() {
	if c.rep.Keys == nil {
		if len(c.head.Removed.Entries) > 0 {
			c.warnf(registry.RemovedFileName, "removals can't be signed until registry/keys.json exists")
		}
		return
	}
	rp, err := c.head.OpenRevocations(c.rep.Keys)
	c.rep.Revocations = rp
	switch {
	case err != nil:
		c.errf(registry.RevocationsFile, "%v", err)
	case rp == nil && len(c.head.Removed.Entries) > 0:
		c.errf(registry.RevocationsFile, "removed.json lists removals, but revocations.json isn't signed yet (hlreg revocations sign)")
	case rp == nil:
		c.warnf(registry.RevocationsFile, "no revocations.json: nodes will say this registry doesn't publish removals (hlreg revocations sign makes an empty one)")
	}
	if c.base != nil && c.base.RevocationsRaw != nil && rp != nil {
		var prev registry.RevocationsPayload
		if sig.PeekPayload(c.base.RevocationsRaw, &prev) == nil && rp.Version < prev.Version {
			c.errf(registry.RevocationsFile, "revocations.json version went down (%d, was %d)", rp.Version, prev.Version)
		}
	}
}

func containsID(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// identity checks that the pull request's author may change every file
// it changes: publisher records and embers only by the GitHub accounts
// the publisher's record (as it is in the base) names; everything else
// only by a maintainer.
func (c *checker) identity() {
	if c.base == nil {
		return
	}
	if c.opts.AuthorID == 0 {
		c.rep.Notes = append(c.rep.Notes, "No pull request author was given (HLREG_PR_AUTHOR_ID), so who may change what wasn't checked.")
		return
	}
	who := fmt.Sprintf("GitHub account %d", c.opts.AuthorID)
	if c.opts.AuthorLogin != "" {
		who = fmt.Sprintf("@%s (GitHub id %d)", c.opts.AuthorLogin, c.opts.AuthorID)
	}
	cfg := c.trustConfig()
	for _, m := range cfg.Maintainers {
		if m.ID == c.opts.AuthorID {
			c.rep.Maintainer = true
			c.rep.Notes = append(c.rep.Notes, fmt.Sprintf("Opened by %s, a maintainer: every file may be changed.", who))
			return
		}
	}
	if c.opts.AuthorCreatedAt == "" {
		c.warnf("", "the author's account age wasn't checked (HLREG_PR_AUTHOR_CREATED_AT not set)")
	} else if t, err := sig.ParseAnyTime(c.opts.AuthorCreatedAt); err != nil {
		c.errf("", "the author's account creation time %q doesn't read as a time", c.opts.AuthorCreatedAt)
	} else if age := registry.Now().Sub(t); age < MinAccountAge {
		c.errf("", "%s was made %s ago; publishing needs a GitHub account at least 14 days old", who, age.Round(time.Hour))
	}
	for _, f := range c.rep.OtherFiles {
		c.errf(f, "only a maintainer may change this file (%s isn't one)", who)
	}
	for _, ch := range c.rep.Changes {
		c.identityFor(ch, who)
	}
}

func (c *checker) identityFor(ch FileChange, who string) {
	parts := strings.Split(ch.Path, "/")
	id := c.opts.AuthorID
	switch {
	case len(parts) == 2 && parts[0] == "publishers" && strings.HasSuffix(parts[1], ".json"):
		h := strings.TrimSuffix(parts[1], ".json")
		if bp := c.base.Publishers[h]; ch.Old != nil {
			if ch.New == nil {
				c.errf(ch.Path, "only a maintainer may delete a publisher record")
			} else if !containsID(bp.AllowedIDs(), id) {
				c.errf(ch.Path, "only the GitHub accounts publishers/%s.json names (as it is on main) may change it; %s isn't one", h, who)
			}
			return
		}
		hp := c.head.Publishers[h]
		if hp == nil || hp.Identity.GitHub == nil || hp.Identity.GitHub.ID != id {
			c.errf(ch.Path, "a new publisher record must name its author's own GitHub account (id %d) as identity.github.id", id)
		}
	case len(parts) >= 3 && parts[0] == "embers":
		name := parts[1]
		var owner string
		be, he := c.base.Embers[name], c.head.Embers[name]
		if be != nil && be.HasMeta {
			owner = be.Meta.Publisher
			if he != nil && he.HasMeta && he.Meta.Publisher != owner {
				c.errf(ch.Path, "moving %s from publisher %s to %s needs a maintainer", name, owner, he.Meta.Publisher)
				return
			}
		} else if he != nil && he.HasMeta {
			owner = he.Meta.Publisher
		}
		rec := c.base.Publishers[owner]
		if rec == nil {
			rec = c.head.Publishers[owner] // a publisher registering in this same pull request
		}
		if !containsID(rec.AllowedIDs(), id) {
			c.errf(ch.Path, "only the GitHub accounts publisher %q names may change %s; %s isn't one", owner, name, who)
			return
		}
		if len(parts) == 4 && ch.Old != nil {
			switch parts[3] {
			case "approval.json":
				c.errf(ch.Path, "only a maintainer may change or remove an approval")
			case "release.json":
				if ch.New == nil {
					c.errf(ch.Path, "only a maintainer may remove a release (a removal goes in removed.json)")
				}
			}
		}
	default:
		c.errf(ch.Path, "only a maintainer may change this file (%s isn't one)", who)
	}
}

// names applies the name rules to embers and publishers new in this
// change (all of them without a base): reserved names are refused, names
// that read like an existing one are flagged.
func (c *checker) names() {
	isNew := func(inBase bool) bool { return c.base == nil || !inBase }
	var existingEmbers, existingHandles []string
	if c.base != nil {
		existingEmbers = c.base.EmberNames()
		existingHandles = c.base.PublisherHandles()
	} else {
		existingEmbers = c.head.EmberNames()
		existingHandles = c.head.PublisherHandles()
	}
	for _, n := range c.head.EmberNames() {
		if c.base != nil && c.base.Embers[n] != nil {
			continue
		}
		if why := names.Reserved(n); why != "" {
			c.errf(registry.EmberPath(n), "%s", why)
		}
		if look := names.Lookalikes(n, existingEmbers); len(look) > 0 {
			c.warnf(registry.EmberPath(n), "the name %q reads like %s: check it isn't meant to pass for another ember", n, strings.Join(look, ", "))
		}
	}
	for _, h := range c.head.PublisherHandles() {
		if !isNew(c.base != nil && c.base.Publishers[h] != nil) {
			continue
		}
		if why := names.Reserved(h); why != "" {
			c.errf(registry.PublisherPath(h), "%s", why)
		}
		if look := names.Lookalikes(h, existingHandles); len(look) > 0 {
			c.warnf(registry.PublisherPath(h), "the handle %q reads like %s", h, strings.Join(look, ", "))
		}
	}
}

func (c *checker) wanted(v *Version) bool {
	if c.opts.SkipPackages {
		return false
	}
	if len(c.opts.Only) > 0 {
		for _, k := range c.opts.Only {
			if k == v.Key() {
				return true
			}
		}
		return false
	}
	return c.opts.InspectAll || v.New || v.Changed || c.rulesChanged(v.Name)
}

// rulesChanged says whether a pull request changes what a version's
// package is judged by: its ember.json (the licence) or registry.json
// (the invited code publishers). Deploy inspects every version, so a
// change that would fail one there must fail the pull request.
func (c *checker) rulesChanged(name string) bool {
	if c.base == nil {
		return false
	}
	if !bytes.Equal(c.base.Tree[registry.ConfigFile], c.head.Tree[registry.ConfigFile]) {
		return true
	}
	path := registry.EmberPath(name)
	return !bytes.Equal(c.base.Tree[path], c.head.Tree[path])
}

func (c *checker) versions() {
	kp := c.rep.Keys
	cfg := c.trustConfig()
	// pass 1: signatures, packages, approvals
	for _, name := range c.head.EmberNames() {
		e := c.head.Embers[name]
		if len(e.Versions) == 0 && e.HasMeta {
			c.warnf(registry.EmberPath(name), "no versions yet")
		}
		for _, ver := range e.SortedVersions() {
			ve := e.Versions[ver]
			if ve.ReleaseRaw == nil {
				continue
			}
			v := &Version{Name: name, Version: ver, Release: ve.Release, ApprovalFile: ve.Approval}
			c.rep.Versions = append(c.rep.Versions, v)
			relPath := registry.ReleasePath(name, ver)
			if c.base == nil {
				v.New = true
			} else {
				var bv *registry.VersionEntry
				if be := c.base.Embers[name]; be != nil {
					bv = be.Versions[ver]
				}
				if bv == nil || bv.ReleaseRaw == nil {
					v.New = true
				} else {
					if !bytes.Equal(bv.ReleaseRaw, ve.ReleaseRaw) {
						c.errf(relPath, "a merged release record can't change: publish a new version instead")
					}
					v.Changed = !bytes.Equal(bv.ApprovalRaw, ve.ApprovalRaw)
				}
			}
			v.Removal = c.head.Removal(name, ver, ve.Release.ArtifactSHA256)
			key, pub, err := c.head.VerifyRelease(name, ver)
			v.KeyID = key.KeyID
			if pub != nil {
				v.KeyFingerprint = sig.Fingerprint(pub)
			}
			if err != nil {
				v.SigErr = err.Error()
				if v.Removal != nil {
					c.warnf(relPath, "%v (it is %s, so it isn't listed)", err, v.Removal.Action)
				} else {
					c.errf(relPath, "%v", err)
				}
			}
			class := ""
			blockedNow := v.Removal != nil && v.Removal.Action == "blocked"
			if c.wanted(v) && (!blockedNow || len(c.opts.Only) > 0) {
				v.Reviewed = true
				c.inspect(v, cfg)
				if v.Package != nil {
					class = v.Package.Class
				}
			}
			if kp != nil && v.SigErr == "" {
				v.Approvals = c.head.VerifyApprovals(name, ver, kp, class, v.KeyFingerprint)
				for _, msg := range v.Approvals.Errors {
					c.errf(registry.ApprovalPath(name, ver), "%s", msg)
				}
				if v.Approvals.V1 && !v.Approvals.V1Current {
					c.warnf(registry.ApprovalPath(name, ver), "the countersign isn't by the counterSign key, so older nodes won't see this version as approved: approve it again")
				}
			}
			// a retired key counts only for what was published before it retired
			if v.SigErr == "" {
				if k, _, retired, _, _ := registry.PublisherKeyFor(c.head.Publishers[ve.Release.Publisher], ve.Release.Signature.KeyID); retired {
					published := registry.Now()
					if at := v.PublishedAt(); at != "" {
						published, _ = sig.ParseTime(at)
					}
					if why := registry.RetiredBefore(k, published); why != "" {
						v.SigErr = why
						v.Approvals = registry.ApprovalStatus{}
						if v.Removal != nil {
							c.warnf(relPath, "%s (it is %s, so it isn't listed)", why, v.Removal.Action)
						} else {
							c.errf(relPath, "%s", why)
						}
					}
				}
			}
			blocked := v.Removal != nil && v.Removal.Action == "blocked"
			v.Listable = v.SigErr == "" && v.Approvals.Listable() && !blocked && v.PackageErr == "" && (v.Package == nil || v.Package.OK())
			if c.opts.RequireApprovals && !blocked && v.SigErr == "" && !v.Approvals.Listable() {
				what := []string{}
				if !v.Approvals.V1 {
					what = append(what, "a v1 countersign")
				}
				if len(v.Approvals.Public) == 0 {
					what = append(what, "a v2 public approval")
				}
				if len(what) == 0 {
					what = append(what, "approvals that verify")
				}
				c.errf(registry.ApprovalPath(name, ver), "%s %s needs %s by a registry approval key (a maintainer runs hlreg approve %s %s)", name, ver, strings.Join(what, " and "), name, ver)
			}
		}
	}
	// pass 2: the previous approved version of each reviewed one, for diffs
	for _, v := range c.rep.Versions {
		if !v.Reviewed || v.Package == nil {
			continue
		}
		var prev *Version
		for _, o := range c.rep.Versions {
			if o.Name != v.Name || !o.Listable || !semver.Less(o.Version, v.Version) {
				continue
			}
			if prev == nil || semver.Less(prev.Version, o.Version) {
				prev = o
			}
		}
		if prev == nil {
			continue
		}
		v.Prev = prev.Version
		if prev.Package != nil {
			v.PrevPackage = prev.Package
			continue
		}
		b, _, err := c.opts.Packages.Get(prev.Release.ArtifactSHA256, prev.Release.ArtifactSize, prev.Release.Source.URL)
		if err != nil {
			v.PrevErr = err.Error()
			continue
		}
		v.PrevPackage = pkgcheck.Inspect(b, pkgcheck.DefaultLimits)
	}
}

// inspect fetches and inspects a version's package and applies the rules
// that need it.
func (c *checker) inspect(v *Version, cfg registry.Config) {
	rel := v.Release
	relPath := registry.ReleasePath(v.Name, v.Version)
	b, from, err := c.opts.Packages.Get(rel.ArtifactSHA256, rel.ArtifactSize, rel.Source.URL)
	if err != nil {
		v.PackageErr = err.Error()
		if c.opts.UnlistMissing {
			c.warnf(relPath, "package: %v (not listed until it can be fetched)", err)
		} else {
			c.errf(relPath, "package: %v", err)
		}
		return
	}
	v.PackageFrom = from
	p := pkgcheck.Inspect(b, pkgcheck.DefaultLimits)
	v.Package = p
	for _, e := range p.Errors {
		c.errf(relPath, "package: %s", e)
	}
	for _, w := range p.Warnings {
		c.warnf(relPath, "package: %s", w)
	}
	if !p.OK() {
		return
	}
	m := p.Manifest
	if m.Name != rel.Name {
		c.errf(relPath, "the package says it's %q, but its signed release is %q", m.Name, rel.Name)
	}
	if m.Version != rel.Version {
		c.errf(relPath, "the package says it's version %q, but its signed release is %q", m.Version, rel.Version)
	}
	if strings.Join(sig.SortedScopes(dedup(m.Scopes)), ",") != strings.Join(sig.SortedScopes(rel.Scopes), ",") {
		c.errf(relPath, "the package asks for [%s], but its signed release names [%s]", strings.Join(m.Scopes, ", "), strings.Join(rel.Scopes, ", "))
	}
	if m.Protocol != rel.Protocol {
		c.errf(relPath, "the package's protocol %d isn't its release's %d", m.Protocol, rel.Protocol)
	}
	if m.Publisher != "" && m.Publisher != rel.Publisher {
		c.warnf(relPath, "the manifest names publisher %q; the release is published by %q", m.Publisher, rel.Publisher)
	}
	meta := c.head.Embers[v.Name].Meta
	if p.Class == "code" {
		if !contains(cfg.CodePublishers, rel.Publisher) {
			c.errf(relPath, "this is a code ember (%s); only invited publishers may list code embers, and %q isn't one yet", strings.Join(p.CodeReasons, "; "), rel.Publisher)
		} else if !contains(c.head.Config.CodePublishers, rel.Publisher) {
			c.errf(relPath, "this is a code ember, and this change takes %q off registry.json's codePublishers: deploy would refuse it (remove the version first)", rel.Publisher)
		}
		if rel.Source.Repository == "" || rel.Source.Commit == "" {
			c.errf(relPath, "a code ember's release names its public source: source.repository and source.commit")
		}
		if meta.License != "" && !registry.LicenseAllowed(meta.License, "code") {
			c.errf(registry.EmberPath(v.Name), "license %q: a code ember needs an OSI-approved licence", meta.License)
		}
	}
}

func dedup(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

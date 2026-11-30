package registry

import (
	"crypto/ed25519"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/metavert-io/hearthloom-embers/internal/names"
	"github.com/metavert-io/hearthloom-embers/internal/semver"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// clockSkew is how far in the future a stated time may be.
const clockSkew = 10 * time.Minute

// Now is the clock (tests set it).
var Now = func() time.Time { return time.Now().UTC() }

// pastTime reads a stated time and refuses one later than now (allowing
// clockSkew): a future approval time would move a version's publish time,
// and a future retirement or revocation would mean nothing yet.
func pastTime(s string) error {
	t, err := sig.ParseTime(s)
	if err != nil {
		return err
	}
	if t.After(Now().Add(clockSkew)) {
		return fmt.Errorf("%s is in the future", s)
	}
	return nil
}

// OSILicenses are the licences a code ember may use (OSI-approved,
// as SPDX ids). TextLicenses add the ones a text ember may use.
var OSILicenses = []string{
	"0BSD", "AFL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0", "Artistic-2.0",
	"BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CDDL-1.0", "ECL-2.0", "EPL-2.0", "EUPL-1.2",
	"GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "ISC",
	"LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MIT-0",
	"MPL-2.0", "MS-PL", "NCSA", "OSL-3.0", "PostgreSQL", "UPL-1.0", "Unlicense", "Zlib",
}

// TextLicenses may be used by a text ember besides the OSI ones.
var TextLicenses = []string{"CC-BY-4.0", "CC-BY-SA-4.0", "CC0-1.0", "CC-BY-3.0"}

// LicenseAllowed says whether an SPDX id is accepted for a class.
func LicenseAllowed(id, class string) bool {
	for _, l := range OSILicenses {
		if l == id {
			return true
		}
	}
	if class == "text" {
		for _, l := range TextLicenses {
			if l == id {
				return true
			}
		}
	}
	return false
}

// HTTPSURL checks a URL people may follow: https, a host, no user info,
// at most 300 characters.
func HTTPSURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(s) > 300 || !sig.LineSafe(s) {
		return fmt.Errorf("%q must be an https:// address of at most 300 characters", s)
	}
	return nil
}

// LoopbackURL says whether s is an http address on this machine, which
// registry.json's url may be for a local preview of the site.
func LoopbackURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") && u.User == nil
}

func plainText(s string, max int) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("isn't UTF-8")
	}
	if len([]rune(s)) > max {
		return fmt.Errorf("is longer than %d characters", max)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 ||
			(r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2060 && r <= 0x206f) ||
			r == 0xfeff || (r >= 0xe0000 && r <= 0xe007f) {
			return fmt.Errorf("holds a control or invisible character (U+%04X)", r)
		}
	}
	return nil
}

func validLogin(s string) bool {
	if s == "" || len(s) > 39 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return !strings.HasPrefix(s, "-")
}

// ValidateConfig checks registry.json.
func (r *Repo) ValidateConfig() {
	f := ConfigFile
	if !r.HasConfig {
		r.problem(f, "missing")
		return
	}
	c := r.Config
	if err := names.Valid(c.Registry); err != nil {
		r.problem(f, "registry: %v", err)
	}
	for k, v := range map[string]string{"url": c.URL, "source": c.Source, "project": c.Project, "hosted": c.Hosted} {
		if k != "url" && v == "" {
			continue
		}
		if k == "url" && LoopbackURL(v) {
			r.warn(f, "url %s is a local preview address; the published registry's is https", v)
			continue
		}
		if err := HTTPSURL(v); err != nil {
			r.problem(f, "%s: %v", k, err)
		}
	}
	if u, err := url.Parse(c.URL); err == nil && (u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(c.URL, "/")) {
		r.problem(f, "url must be the site's root, with no path and no trailing slash (addresses are built as url + \"/…\")")
	}
	for _, k := range c.RootKeys {
		if err := checkKeyEntry(k); err != nil {
			r.problem(f, "rootKeys: %v", err)
		}
	}
	for _, h := range c.CodePublishers {
		if err := names.Valid(h); err != nil {
			r.problem(f, "codePublishers: %v", err)
		}
	}
	for _, m := range c.Maintainers {
		if m.ID <= 0 || !validLogin(m.Login) {
			r.problem(f, "maintainers: each names a GitHub numeric id and login")
		}
	}
	if len(c.Maintainers) == 0 {
		r.warn(f, "no maintainers listed: nobody may change files outside publishers/ and embers/")
	}
}

func checkKeyEntry(k KeyEntry) error {
	pub, err := sig.ParsePublicKey(k.PublicKey)
	if err != nil {
		return err
	}
	if sig.KeyID(pub) != k.KeyID {
		return fmt.Errorf("keyId %q doesn't match its public key (it is %s)", k.KeyID, sig.KeyID(pub))
	}
	return nil
}

// ValidatePublishers checks each publisher record on its own.
func (r *Repo) ValidatePublishers() {
	for _, h := range r.PublisherHandles() {
		p := r.Publishers[h]
		f := PublisherPath(h)
		if p.Handle != h {
			r.problem(f, "handle %q doesn't match the file name", p.Handle)
		}
		if err := names.Valid(h); err != nil {
			r.problem(f, "handle: %v", err)
		}
		if p.DisplayName == "" {
			r.problem(f, "displayName is required")
		} else if err := plainText(p.DisplayName, 60); err != nil {
			r.problem(f, "displayName %v", err)
		}
		if len(p.Keys) == 0 {
			r.warn(f, "no active keys: nothing new can be published under this handle")
		}
		ids := map[string]string{}
		check := func(list string, k PublisherKey) {
			if k.Alg != sig.Alg {
				r.problem(f, "%s: key %s: alg must be %q", list, k.KeyID, sig.Alg)
			}
			if err := checkKeyEntry(KeyEntry{KeyID: k.KeyID, PublicKey: k.PublicKey}); err != nil {
				r.problem(f, "%s: %v", list, err)
			}
			if prev, dup := ids[k.KeyID]; dup {
				r.problem(f, "key %s appears in both %s and %s", k.KeyID, prev, list)
			}
			ids[k.KeyID] = list
		}
		for _, k := range p.Keys {
			check("keys", k)
			if k.RetiredAt != "" || k.RevokedAt != "" {
				r.problem(f, "keys: an active key has no retiredAt or revokedAt")
			}
		}
		for _, k := range p.RetiredKeys {
			check("retiredKeys", k)
			if err := pastTime(k.RetiredAt); err != nil {
				r.problem(f, "retiredKeys: %s: retiredAt: %v", k.KeyID, err)
			}
		}
		for _, k := range p.RevokedKeys {
			check("revokedKeys", k)
			if err := pastTime(k.RevokedAt); err != nil {
				r.problem(f, "revokedKeys: %s: revokedAt: %v", k.KeyID, err)
			}
			if err := plainText(k.Reason, 300); err != nil || k.Reason == "" {
				r.problem(f, "revokedKeys: %s: a reason of up to 300 characters is required", k.KeyID)
			}
		}
		gh := p.Identity.GitHub
		if gh == nil || gh.ID <= 0 || !validLogin(gh.Login) {
			r.problem(f, "identity.github must name the publisher's GitHub numeric id and login")
		} else {
			for _, m := range gh.Members {
				if m.ID <= 0 || !validLogin(m.Login) {
					r.problem(f, "identity.github.members: each names a GitHub numeric id and login")
				}
			}
		}
		if p.Identity.Domain != "" {
			r.warn(f, "identity.domain isn't checked yet; only the GitHub identity counts")
		}
	}
}

// ValidateEmbers checks each ember.json and release.json on its own.
func (r *Repo) ValidateEmbers() {
	for _, name := range r.EmberNames() {
		e := r.Embers[name]
		f := EmberPath(name)
		if err := names.Valid(name); err != nil {
			r.problem(f, "%v", err)
		}
		if e.HasMeta {
			m := e.Meta
			if m.Name != name {
				r.problem(f, "name %q doesn't match the folder", m.Name)
			}
			if _, ok := r.Publishers[m.Publisher]; !ok {
				r.problem(f, "publisher %q has no publishers/%s.json", m.Publisher, m.Publisher)
			}
			if m.DisplayName == "" {
				r.problem(f, "displayName is required")
			} else if err := plainText(m.DisplayName, 60); err != nil {
				r.problem(f, "displayName %v", err)
			}
			if m.Description == "" {
				r.problem(f, "description is required")
			} else if err := plainText(m.Description, 300); err != nil {
				r.problem(f, "description %v", err)
			}
			for k, v := range map[string]string{"homepage": m.Homepage, "sourceUrl": m.SourceURL} {
				if v != "" {
					if err := HTTPSURL(v); err != nil {
						r.problem(f, "%s: %v", k, err)
					}
				}
			}
			if len(m.Tags) > 8 {
				r.problem(f, "at most 8 tags")
			}
			for _, t := range m.Tags {
				if err := names.Valid(t); err != nil || len(t) > 24 {
					r.problem(f, "tag %q: tags are 1-24 of a-z, 0-9 and -", t)
				}
			}
			if !LicenseAllowed(m.License, "text") {
				r.problem(f, "license %q isn't on the accepted list (an SPDX id: OSI-approved for code; those or CC-BY-4.0, CC-BY-SA-4.0, CC0-1.0 for text)", m.License)
			}
		}
		for _, ver := range sortedVersions(e) {
			v := e.Versions[ver]
			if v.ReleaseRaw != nil {
				r.validateRelease(name, ver, e, v)
			}
			if v.Approval != nil {
				r.validateApprovalShape(name, ver, v.Approval)
			}
		}
	}
}

func sortedVersions(e *EmberEntry) []string {
	out := make([]string, 0, len(e.Versions))
	for v := range e.Versions {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return semver.Less(out[i], out[j]) })
	return out
}

// SortedVersions lists an ember's versions, oldest first.
func (e *EmberEntry) SortedVersions() []string { return sortedVersions(e) }

func (r *Repo) validateRelease(name, ver string, e *EmberEntry, v *VersionEntry) {
	f := ReleasePath(name, ver)
	rel := v.Release
	if _, err := semver.Parse(ver); err != nil {
		r.problem(f, "version folder: %v", err)
	}
	if rel.Name != name {
		r.problem(f, "name %q doesn't match the folder", rel.Name)
	}
	if rel.Version != ver {
		r.problem(f, "version %q doesn't match the folder", rel.Version)
	}
	if rel.Protocol != 1 {
		r.problem(f, "protocol must be 1")
	}
	seen := map[string]bool{}
	for _, s := range rel.Scopes {
		if seen[s] {
			r.problem(f, "scope %q is listed twice", s)
		}
		seen[s] = true
		if s != "read" && s != "ingest" && s != "notify" {
			r.problem(f, "scope %q: this registry lists embers asking only for read, ingest and notify", s)
		}
	}
	if rel.Scopes == nil {
		r.problem(f, "scopes is required (an empty list for a text-only ember)")
	}
	if e.HasMeta && rel.Publisher != e.Meta.Publisher {
		r.problem(f, "publisher %q isn't the ember's publisher %q", rel.Publisher, e.Meta.Publisher)
	}
	if err := names.Valid(rel.Publisher); err != nil {
		r.problem(f, "publisher: %v", err)
	}
	if !sig.IsSHA256Hex(rel.ArtifactSHA256) {
		r.problem(f, "artifactSha256 must be 64 lowercase hex digits")
	}
	if rel.ArtifactSize <= 0 {
		r.problem(f, "artifactSize must be the package's size in bytes")
	}
	if rel.Signature.Alg != sig.Alg {
		r.problem(f, "signature.alg must be %q", sig.Alg)
	}
	if !strings.HasPrefix(rel.Signature.KeyID, "ed25519:") || rel.Signature.Sig == "" {
		r.problem(f, "signature must carry a keyId and a sig")
	}
	if err := HTTPSURL(rel.Source.URL); err != nil {
		r.problem(f, "source.url: %v", err)
	}
	if rel.Source.Repository != "" {
		if err := HTTPSURL(rel.Source.Repository); err != nil {
			r.problem(f, "source.repository: %v", err)
		}
	}
	if rel.Source.Commit != "" && !isCommit(rel.Source.Commit) {
		r.problem(f, "source.commit must be a full commit id (40 or 64 lowercase hex)")
	}
	if rel.Source.Commit != "" && rel.Source.Repository == "" {
		r.problem(f, "source.commit needs source.repository")
	}
}

func isCommit(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (r *Repo) validateApprovalShape(name, ver string, a *ApprovalFile) {
	f := ApprovalPath(name, ver)
	if cs := a.Countersign; cs != nil {
		if cs.Alg != sig.Alg {
			r.problem(f, "countersign.alg must be %q", sig.Alg)
		}
		if err := pastTime(cs.ApprovedAt); err != nil {
			r.problem(f, "countersign.approvedAt: %v", err)
		}
		if err := names.Valid(cs.Operator); err != nil {
			r.problem(f, "countersign.operator must be a maintainer handle: %v", err)
		}
	}
	for i, ap := range a.Approvals {
		where := fmt.Sprintf("approvals[%d]", i)
		if ap.Alg != sig.Alg {
			r.problem(f, "%s.alg must be %q", where, sig.Alg)
		}
		if ap.Class != "text" && ap.Class != "code" {
			r.problem(f, "%s.class must be text or code", where)
		}
		if ap.Audience != "public" && ap.Audience != "hosted" {
			r.problem(f, "%s.audience must be public or hosted", where)
		}
		if ap.Reviewed != "human" && ap.Reviewed != "auto" {
			r.problem(f, "%s.reviewed must be human or auto", where)
		}
		if err := pastTime(ap.ApprovedAt); err != nil {
			r.problem(f, "%s.approvedAt: %v", where, err)
		}
		if err := names.Valid(ap.Approver); err != nil {
			r.problem(f, "%s.approver must be a maintainer handle: %v", where, err)
		}
	}
}

// ValidateRemoved checks removed.json.
func (r *Repo) ValidateRemoved() {
	seen := map[string]bool{}
	for i, e := range r.Removed.Entries {
		where := fmt.Sprintf("entries[%d]", i)
		if err := names.Valid(e.Name); err != nil {
			r.problem(RemovedFileName, "%s: %v", where, err)
		}
		if e.Version != "*" {
			if _, err := semver.Parse(e.Version); err != nil {
				r.problem(RemovedFileName, "%s: version must be a version or *: %v", where, err)
			}
		}
		if e.SHA256 != "" && !sig.IsSHA256Hex(e.SHA256) {
			r.problem(RemovedFileName, "%s: sha256 must be 64 lowercase hex digits", where)
		}
		if e.Action != "yanked" && e.Action != "blocked" {
			r.problem(RemovedFileName, "%s: action must be yanked or blocked", where)
		}
		if e.Reason == "" {
			r.problem(RemovedFileName, "%s: a reason is required (the removals list is public)", where)
		} else if err := plainText(e.Reason, 500); err != nil {
			r.problem(RemovedFileName, "%s: reason %v", where, err)
		}
		if err := pastTime(e.At); err != nil {
			r.problem(RemovedFileName, "%s: at: %v", where, err)
		}
		key := e.Name + "@" + e.Version + "#" + e.SHA256
		if seen[key] {
			r.problem(RemovedFileName, "%s: %s %s is listed twice", where, e.Name, e.Version)
		}
		seen[key] = true
	}
}

// Removal returns the strongest removal that covers a version (blocked
// over yanked), or nil.
func (r *Repo) Removal(name, version, sha string) *Removal {
	var found *Removal
	for i := range r.Removed.Entries {
		e := &r.Removed.Entries[i]
		if e.Name != name || (e.Version != "*" && e.Version != version) || (e.SHA256 != "" && e.SHA256 != sha) {
			continue
		}
		if found == nil || e.Action == "blocked" {
			found = e
		}
	}
	return found
}

// PublisherKeyFor finds the key a release names among a publisher's keys:
// an active key, a retired one (retired = true; whether it still counts
// depends on when the release was published — RetiredBefore), or a revoked
// one (revoked = true: it verifies nothing).
func PublisherKeyFor(p *Publisher, keyID string) (key PublisherKey, pub ed25519.PublicKey, retired, revoked bool, err error) {
	if p == nil {
		return key, nil, false, false, fmt.Errorf("no publisher record")
	}
	find := func(list []PublisherKey) (PublisherKey, bool) {
		for _, k := range list {
			if k.KeyID == keyID {
				return k, true
			}
		}
		return PublisherKey{}, false
	}
	if k, ok := find(p.RevokedKeys); ok {
		pk, err := sig.ParsePublicKey(k.PublicKey)
		return k, pk, false, true, err
	}
	if k, ok := find(p.Keys); ok {
		pk, err := sig.ParsePublicKey(k.PublicKey)
		return k, pk, false, false, err
	}
	if k, ok := find(p.RetiredKeys); ok {
		pk, err := sig.ParsePublicKey(k.PublicKey)
		return k, pk, true, false, err
	}
	return key, nil, false, false, fmt.Errorf("publisher %s has no key %s", p.Handle, keyID)
}

// RetiredBefore says why a retired key no longer counts for a release
// published at `published` (the approval time), or "" when it does: a key
// retired in good standing keeps verifying what was published before it
// was retired.
func RetiredBefore(k PublisherKey, published time.Time) string {
	retired, err := sig.ParseTime(k.RetiredAt)
	if err != nil {
		return fmt.Sprintf("key %s has no readable retiredAt", k.KeyID)
	}
	if !published.Before(retired) {
		return fmt.Sprintf("key %s was retired at %s, before this version was published (%s)", k.KeyID, k.RetiredAt, sig.FormatTime(published))
	}
	return ""
}

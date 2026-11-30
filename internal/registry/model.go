// Package registry is the repository's source of truth: registry.json,
// publishers/<handle>.json, embers/<name>/ember.json and each version's
// release.json and approval.json, removed.json, and the signed files
// under registry/. It loads them from a folder or a git revision and
// checks each file on its own; cross-file rules live in package check.
package registry

// Config is registry.json.
type Config struct {
	Registry         string          `json:"registry"`
	URL              string          `json:"url"`
	Source           string          `json:"source"`
	Project          string          `json:"project"`
	Hosted           string          `json:"hosted"`
	RootKeys         []KeyEntry      `json:"rootKeys"`
	CounterSignKeyID string          `json:"counterSignKeyId"`
	CodePublishers   []string        `json:"codePublishers"`
	Maintainers      []GitHubAccount `json:"maintainers"`
}

// GitHubAccount names a GitHub account by its numeric id (what CI
// checks; logins can change hands) and its login (for people).
type GitHubAccount struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// KeyEntry is a registry key in keys.json and registry.json.
type KeyEntry struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
}

// PublisherKey is one of a publisher's keys.
type PublisherKey struct {
	KeyID     string `json:"keyId"`
	Alg       string `json:"alg"`
	PublicKey string `json:"publicKey"`
	RetiredAt string `json:"retiredAt,omitempty"`
	RevokedAt string `json:"revokedAt,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Publisher is publishers/<handle>.json, served as-is at
// publishers/<handle>.
type Publisher struct {
	Handle      string         `json:"handle"`
	DisplayName string         `json:"displayName"`
	Keys        []PublisherKey `json:"keys"`
	RetiredKeys []PublisherKey `json:"retiredKeys,omitempty"`
	RevokedKeys []PublisherKey `json:"revokedKeys,omitempty"`
	Identity    Identity       `json:"identity"`
}

// Identity says how the registry knows who a publisher is.
type Identity struct {
	GitHub *GitHubIdentity `json:"github,omitempty"`
	Domain string          `json:"domain,omitempty"`
}

// GitHubIdentity is the publisher's GitHub account (a user or an
// organization), and the user accounts that may also change its files.
type GitHubIdentity struct {
	ID      int64           `json:"id"`
	Login   string          `json:"login"`
	Members []GitHubAccount `json:"members,omitempty"`
}

// AllowedIDs are the GitHub numeric ids that may change this
// publisher's files.
func (p *Publisher) AllowedIDs() []int64 {
	if p == nil || p.Identity.GitHub == nil {
		return nil
	}
	ids := []int64{p.Identity.GitHub.ID}
	for _, m := range p.Identity.GitHub.Members {
		ids = append(ids, m.ID)
	}
	return ids
}

// Ember is embers/<name>/ember.json: what the gallery shows.
type Ember struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName"`
	Description string   `json:"description"`
	Publisher   string   `json:"publisher"`
	Homepage    string   `json:"homepage,omitempty"`
	SourceURL   string   `json:"sourceUrl,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	License     string   `json:"license"`
}

// Release is embers/<name>/<version>/release.json: the record the
// publisher signed, and where the bytes come from. It has no publishedAt:
// a version is published when the registry approves it, and the record
// nodes read carries that time (the v2 approval's approvedAt).
type Release struct {
	Name           string    `json:"name"`
	Version        string    `json:"version"`
	Protocol       int       `json:"protocol"`
	Scopes         []string  `json:"scopes"`
	Publisher      string    `json:"publisher"`
	ArtifactSHA256 string    `json:"artifactSha256"`
	ArtifactSize   int64     `json:"artifactSize"`
	Signature      Signature `json:"signature"`
	Source         Source    `json:"source"`
}

// Signature is a publisher's release signature.
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"keyId"`
	Sig   string `json:"sig"`
}

// Source is the release's provenance: for people and CI, not nodes.
type Source struct {
	Repository string `json:"repository,omitempty"`
	Commit     string `json:"commit,omitempty"`
	URL        string `json:"url"`
}

// Countersign is a v1 approval.
type Countersign struct {
	Alg        string `json:"alg"`
	KeyID      string `json:"keyId"`
	Sig        string `json:"sig"`
	ApprovedAt string `json:"approvedAt"`
	Operator   string `json:"operator"`
}

// Approval is a v2 approval.
type Approval struct {
	Alg        string `json:"alg"`
	KeyID      string `json:"keyId"`
	Sig        string `json:"sig"`
	Class      string `json:"class"`
	Audience   string `json:"audience"`
	Reviewed   string `json:"reviewed"`
	ApprovedAt string `json:"approvedAt"`
	Approver   string `json:"approver"`
}

// ApprovalFile is embers/<name>/<version>/approval.json, written by
// `hlreg approve` on the maintainer's machine.
type ApprovalFile struct {
	Countersign *Countersign `json:"countersign,omitempty"`
	Approvals   []Approval   `json:"approvals"`
}

// Removal is one entry of removed.json (and of revocations.json).
type Removal struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256,omitempty"`
	Action  string `json:"action"`
	Reason  string `json:"reason"`
	At      string `json:"at"`
}

// RemovedFile is removed.json: the public list of removals.
type RemovedFile struct {
	Entries []Removal `json:"entries"`
}

// KeysPayload is keys.json's payload.
type KeysPayload struct {
	Type     string     `json:"type"`
	Registry string     `json:"registry"`
	Version  int64      `json:"version"`
	IssuedAt string     `json:"issuedAt"`
	Expires  string     `json:"expires"`
	Root     []KeyEntry `json:"root"`
	// RetiredRoot names the outgoing root of a rotation: it signs this list
	// (beside the new root) and counts for nothing after it.
	RetiredRoot []KeyEntry `json:"retiredRoot,omitempty"`
	Approval    []KeyEntry `json:"approval"`
	Snapshot    []KeyEntry `json:"snapshot"`
}

// SnapshotPayload is snapshot.json's payload.
type SnapshotPayload struct {
	Type     string            `json:"type"`
	Registry string            `json:"registry"`
	Version  int64             `json:"version"`
	IssuedAt string            `json:"issuedAt"`
	Expires  string            `json:"expires"`
	Files    map[string]string `json:"files"`
}

// RevokedKey is a revoked publisher key in revocations.json.
type RevokedKey struct {
	Publisher   string `json:"publisher"`
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
	At          string `json:"at"`
}

// RevocationsPayload is revocations.json's payload.
type RevocationsPayload struct {
	Type        string       `json:"type"`
	Registry    string       `json:"registry"`
	Version     int64        `json:"version"`
	IssuedAt    string       `json:"issuedAt"`
	Entries     []Removal    `json:"entries"`
	RevokedKeys []RevokedKey `json:"revokedKeys"`
}

package registry

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
)

// Source file paths.
const (
	ConfigFile      = "registry.json"
	RemovedFileName = "removed.json"
	KeysFile        = "registry/keys.json"
	RevocationsFile = "registry/revocations.json"
)

// SourceRoots are the paths that make up the registry's source.
var SourceRoots = []string{ConfigFile, RemovedFileName, "publishers", "embers", "registry"}

// maxSourceFile bounds any one source file.
const maxSourceFile = 1 << 20

// Tree is the registry's source files by slash path.
type Tree map[string][]byte

// Paths lists the tree's paths, sorted.
func (t Tree) Paths() []string {
	out := make([]string, 0, len(t))
	for p := range t {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// TreeFromDir reads the registry's source files from a working folder,
// as TreeFromGit reads them from a revision: every file, hidden ones
// included (Parse names any that doesn't belong). Links are refused: a
// source file is a plain file in the repository.
func TreeFromDir(root string) (Tree, error) {
	t := Tree{}
	for _, r := range SourceRoots {
		full := filepath.Join(root, filepath.FromSlash(r))
		info, err := os.Lstat(full)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			if err := t.addFile(root, full, info); err != nil {
				return nil, err
			}
			continue
		}
		// every file counts, hidden ones too: git carries them, so skipping
		// one here would hide it from a pull request's review while the
		// base revision still has it
		err = filepath.WalkDir(full, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			return t.addFile(root, p, info)
		})
		if err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t Tree) addFile(root, full string, info fs.FileInfo) error {
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return err
	}
	rel = filepath.ToSlash(rel)
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s isn't a plain file (links aren't allowed in the registry's source)", rel)
	}
	if info.Size() > maxSourceFile {
		return fmt.Errorf("%s is larger than %d bytes", rel, maxSourceFile)
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return err
	}
	t[rel] = b
	return nil
}

// TreeFromGit reads the registry's source files as they are at a git
// revision of the repository in dir.
func TreeFromGit(dir, rev string) (Tree, error) {
	if strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("%q isn't a revision", rev)
	}
	args := append([]string{"-C", dir, "ls-tree", "-r", "-z", "--full-tree", rev, "--"}, SourceRoots...)
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-tree %s: %v", rev, gitErr(err))
	}
	type obj struct{ mode, sha, path string }
	var objs []obj
	for _, rec := range strings.Split(string(out), "\x00") {
		if rec == "" {
			continue
		}
		meta, p, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 {
			return nil, fmt.Errorf("git ls-tree: unexpected line %q", rec)
		}
		if f[1] != "blob" || (f[0] != "100644" && f[0] != "100755") {
			return nil, fmt.Errorf("%s at %s isn't a plain file (mode %s)", p, rev, f[0])
		}
		objs = append(objs, obj{f[0], f[2], p})
	}
	t := Tree{}
	if len(objs) == 0 {
		return t, nil
	}
	cmd := exec.Command("git", "-C", dir, "cat-file", "--batch")
	var in bytes.Buffer
	for _, o := range objs {
		in.WriteString(o.sha + "\n")
	}
	cmd.Stdin = &in
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %v", gitErr(err))
	}
	r := bufio.NewReader(bytes.NewReader(raw))
	for _, o := range objs {
		head, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("git cat-file: %v", err)
		}
		f := strings.Fields(head)
		if len(f) != 3 || f[0] != o.sha {
			return nil, fmt.Errorf("git cat-file: unexpected header %q", head)
		}
		n, err := strconv.Atoi(f[2])
		if err != nil || n > maxSourceFile {
			return nil, fmt.Errorf("%s at %s is too large", o.path, rev)
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("git cat-file: %v", err)
		}
		if _, err := r.ReadByte(); err != nil { // the newline after each object
			return nil, fmt.Errorf("git cat-file: %v", err)
		}
		t[o.path] = body
	}
	return t, nil
}

// ChangedTracked lists the tracked files that differ between a git
// revision and the working tree of the repository in dir.
func ChangedTracked(dir, rev string) ([]string, error) {
	if strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("%q isn't a revision", rev)
	}
	out, err := exec.Command("git", "-C", dir, "diff", "--name-only", "-z", "--no-renames", rev, "--").Output()
	if err != nil {
		return nil, fmt.Errorf("git diff %s: %v", rev, gitErr(err))
	}
	var paths []string
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

func gitErr(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return errors.New(strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}

// Problem is one finding about one file.
type Problem struct {
	File    string `json:"file"`
	Message string `json:"message"`
	Warning bool   `json:"warning,omitempty"`
}

// VersionEntry is one version's files.
type VersionEntry struct {
	Release     Release
	ReleaseRaw  []byte
	Approval    *ApprovalFile
	ApprovalRaw []byte
}

// EmberEntry is one ember's files.
type EmberEntry struct {
	Meta     Ember
	MetaRaw  []byte
	HasMeta  bool
	Versions map[string]*VersionEntry
}

// Repo is the registry's source, parsed.
type Repo struct {
	Tree           Tree
	Config         Config
	HasConfig      bool
	Publishers     map[string]*Publisher
	Embers         map[string]*EmberEntry
	Removed        RemovedFile
	KeysRaw        []byte
	RevocationsRaw []byte
	Problems       []Problem
}

func (r *Repo) problem(file, format string, a ...any) {
	r.Problems = append(r.Problems, Problem{File: file, Message: fmt.Sprintf(format, a...)})
}

func (r *Repo) warn(file, format string, a ...any) {
	r.Problems = append(r.Problems, Problem{File: file, Message: fmt.Sprintf(format, a...), Warning: true})
}

// Parse reads every source file of a tree. Files that don't parse, or
// that sit where no source file belongs, are problems; nothing is
// dropped silently.
func Parse(t Tree) *Repo {
	r := &Repo{Tree: t, Publishers: map[string]*Publisher{}, Embers: map[string]*EmberEntry{}}
	for _, p := range t.Paths() {
		raw := t[p]
		parts := strings.Split(p, "/")
		switch {
		case p == ConfigFile:
			if err := jsonx.Strict(raw, &r.Config); err != nil {
				r.problem(p, "doesn't parse: %v", err)
				continue
			}
			r.HasConfig = true
		case p == RemovedFileName:
			if err := jsonx.Strict(raw, &r.Removed); err != nil {
				r.problem(p, "doesn't parse: %v", err)
			}
		case p == KeysFile:
			r.KeysRaw = raw
		case p == RevocationsFile:
			r.RevocationsRaw = raw
		case len(parts) == 2 && parts[0] == "publishers" && strings.HasSuffix(parts[1], ".json"):
			var pub Publisher
			if err := jsonx.Strict(raw, &pub); err != nil {
				r.problem(p, "doesn't parse: %v", err)
				continue
			}
			r.Publishers[strings.TrimSuffix(parts[1], ".json")] = &pub
		case len(parts) == 3 && parts[0] == "embers" && parts[2] == "ember.json":
			e := r.ember(parts[1])
			if err := jsonx.Strict(raw, &e.Meta); err != nil {
				r.problem(p, "doesn't parse: %v", err)
				continue
			}
			e.MetaRaw, e.HasMeta = raw, true
		case len(parts) == 4 && parts[0] == "embers" && parts[3] == "release.json":
			v := r.version(parts[1], parts[2])
			if err := jsonx.Strict(raw, &v.Release); err != nil {
				r.problem(p, "doesn't parse: %v", err)
				continue
			}
			v.ReleaseRaw = raw
		case len(parts) == 4 && parts[0] == "embers" && parts[3] == "approval.json":
			v := r.version(parts[1], parts[2])
			var a ApprovalFile
			if err := jsonx.Strict(raw, &a); err != nil {
				r.problem(p, "doesn't parse: %v", err)
				continue
			}
			v.Approval, v.ApprovalRaw = &a, raw
		case hidden(parts):
			r.problem(p, "a hidden file: the registry's source holds none (remove it)")
		default:
			r.problem(p, "no registry file belongs here (expected registry.json, removed.json, publishers/<handle>.json, embers/<name>/ember.json, embers/<name>/<version>/release.json or approval.json, registry/keys.json, registry/revocations.json)")
		}
	}
	for name, e := range r.Embers {
		if !e.HasMeta {
			r.problem(path.Join("embers", name, "ember.json"), "missing: every ember needs an ember.json")
		}
		for ver, v := range e.Versions {
			if v.ReleaseRaw == nil {
				r.problem(path.Join("embers", name, ver, "release.json"), "missing: a version folder needs its release.json")
			}
		}
	}
	return r
}

func hidden(parts []string) bool {
	for _, p := range parts {
		if strings.HasPrefix(p, ".") {
			return true
		}
	}
	return false
}

func (r *Repo) ember(name string) *EmberEntry {
	e, ok := r.Embers[name]
	if !ok {
		e = &EmberEntry{Versions: map[string]*VersionEntry{}}
		r.Embers[name] = e
	}
	return e
}

func (r *Repo) version(name, ver string) *VersionEntry {
	e := r.ember(name)
	v, ok := e.Versions[ver]
	if !ok {
		v = &VersionEntry{}
		e.Versions[ver] = v
	}
	return v
}

// EmberNames lists the embers, sorted.
func (r *Repo) EmberNames() []string {
	out := make([]string, 0, len(r.Embers))
	for n := range r.Embers {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// PublisherHandles lists the publishers, sorted.
func (r *Repo) PublisherHandles() []string {
	out := make([]string, 0, len(r.Publishers))
	for h := range r.Publishers {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ReleasePath and ApprovalPath name a version's files.
func ReleasePath(name, version string) string {
	return path.Join("embers", name, version, "release.json")
}
func ApprovalPath(name, version string) string {
	return path.Join("embers", name, version, "approval.json")
}
func EmberPath(name string) string       { return path.Join("embers", name, "ember.json") }
func PublisherPath(handle string) string { return path.Join("publishers", handle+".json") }

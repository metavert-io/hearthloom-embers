package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/fetch"
	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/review"
	"github.com/metavert-io/hearthloom-embers/internal/site"
)

// defaultPackages is where fetched packages are kept (gitignored).
const defaultPackages = ".cache/packages"

func resolver(repo, packages string, offline bool, siteURL string) *fetch.Resolver {
	dir := packages
	if dir == "" {
		dir = filepath.Join(repo, defaultPackages)
	}
	return &fetch.Resolver{Dir: dir, Offline: offline, SiteURL: siteURL}
}

func runCheck(e *Env, args []string) error {
	fs := newFlags(e, "check", "check [flags]", `
Checks the registry's source: every file on its own, who may change what
(against --base, with the pull request author from HLREG_PR_AUTHOR_ID,
HLREG_PR_AUTHOR_LOGIN and HLREG_PR_AUTHOR_CREATED_AT), names, keys,
signatures, approvals and removals, and each new or changed version's
package, fetched from its source.url (or found in --packages) and read
without running it. Writes the review a person reads to --summary.
Exits 1 when anything is wrong.`)
	repo := fs.String("repo", ".", "the registry repository")
	base := fs.String("base", "", "a git revision to compare with (a pull request's base)")
	packages := fs.String("packages", "", "folder of <sha256>.zip packages; fetched ones are kept here (default <repo>/"+defaultPackages+")")
	offline := fs.Bool("offline", false, "never fetch; use only --packages")
	all := fs.Bool("all", false, "inspect and review every version's package, not only new and changed ones")
	require := fs.Bool("require-approvals", false, "every listed version must carry valid v1 and v2 approvals")
	unlistMissing := fs.Bool("unlist-missing", false, "a package that can't be got unlists its version (a warning), for deploy")
	summary := fs.String("summary", "", "append the Markdown review to this file (e.g. $GITHUB_STEP_SUMMARY)")
	limit := fs.Int("summary-limit", 1000000, "cut the summary at this many bytes")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	opts := check.Options{
		RepoDir: *repo, BaseRev: *base, InspectAll: *all, RequireApprovals: *require, UnlistMissing: *unlistMissing,
		AuthorLogin: e.Getenv("HLREG_PR_AUTHOR_LOGIN"), AuthorCreatedAt: e.Getenv("HLREG_PR_AUTHOR_CREATED_AT"),
	}
	if id := strings.TrimSpace(e.Getenv("HLREG_PR_AUTHOR_ID")); id != "" {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil || n <= 0 {
			return usageErr("HLREG_PR_AUTHOR_ID must be a GitHub numeric id")
		}
		opts.AuthorID = n
	}
	opts.Packages = resolver(*repo, *packages, *offline, siteURLOf(*repo))
	rep, err := check.Run(opts)
	if err != nil {
		return err
	}
	if *summary != "" {
		f, err := os.OpenFile(*summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(review.Truncate(review.Summary(rep), *limit))
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
	}
	if *asJSON {
		if err := printJSON(e.Stdout, checkJSON(rep)); err != nil {
			return err
		}
	} else {
		printProblems(e, rep)
	}
	if len(rep.Errors()) > 0 {
		return errFailed
	}
	return nil
}

func printProblems(e *Env, rep *check.Report) {
	for _, n := range rep.Notes {
		fmt.Fprintf(e.Stderr, "note: %s\n", n)
	}
	for _, p := range rep.Warnings() {
		fmt.Fprintf(e.Stderr, "warning: %s: %s\n", orPR(p.File), p.Message)
	}
	for _, p := range rep.Errors() {
		fmt.Fprintf(e.Stderr, "error: %s: %s\n", orPR(p.File), p.Message)
	}
	reviewed, listable := 0, 0
	for _, v := range rep.Versions {
		if v.Reviewed {
			reviewed++
		}
		if v.Listable {
			listable++
		}
	}
	fmt.Fprintf(e.Stderr, "%d version(s), %d inspected, %d approved for listing; %d error(s), %d warning(s)\n",
		len(rep.Versions), reviewed, listable, len(rep.Errors()), len(rep.Warnings()))
}

func orPR(f string) string {
	if f == "" {
		return "(pull request)"
	}
	return f
}

type versionJSON struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	New       bool   `json:"new"`
	Changed   bool   `json:"changed"`
	Inspected bool   `json:"inspected"`
	Class     string `json:"class,omitempty"`
	Signature bool   `json:"signatureVerified"`
	V1        bool   `json:"countersigned"`
	V2Public  bool   `json:"approvedPublic"`
	Human     bool   `json:"reviewedByPerson"`
	Removed   string `json:"removed,omitempty"`
	Listable  bool   `json:"listable"`
}

func checkJSON(rep *check.Report) any {
	var vs []versionJSON
	for _, v := range rep.Versions {
		j := versionJSON{Name: v.Name, Version: v.Version, New: v.New, Changed: v.Changed, Inspected: v.Reviewed,
			Signature: v.SigErr == "", V1: v.Approvals.V1, V2Public: len(v.Approvals.Public) > 0,
			Human: v.Approvals.Human, Listable: v.Listable}
		if v.Package != nil {
			j.Class = v.Package.Class
		}
		if v.Removal != nil {
			j.Removed = v.Removal.Action
		}
		vs = append(vs, j)
	}
	return map[string]any{
		"ok":       len(rep.Errors()) == 0,
		"errors":   nonNilProblems(rep.Errors()),
		"warnings": nonNilProblems(rep.Warnings()),
		"notes":    rep.Notes,
		"versions": vs,
	}
}

func nonNilProblems[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func runFetch(e *Env, args []string) error {
	fs := newFlags(e, "fetch", "fetch --packages <dir> [flags]", `
Downloads the package of every listable version (signed, approved, not
blocked) that the package folder lacks, from its source.url or else the
registry's own /packages/, checks its sha256 and size, and saves it as
<sha256>.zip. Prints the files it added (one per line, or --json). A
package that can't be got is reported on stderr and skipped: hlreg check
--unlist-missing and hlreg build --unlist-missing then leave its version
out, so one source going away doesn't stop the rest of the site.`)
	repo := fs.String("repo", ".", "the registry repository")
	packages := fs.String("packages", "", "the package folder (required)")
	asJSON := fs.Bool("json", false, "print the added files as JSON")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *packages == "" {
		return usageErr("--packages is required")
	}
	rep, err := check.Run(check.Options{RepoDir: *repo, SkipPackages: true})
	if err != nil {
		return err
	}
	r := &fetch.Resolver{Dir: *packages}
	if registry.HTTPSURL(rep.Head.Config.URL) == nil {
		r.SiteURL = rep.Head.Config.URL // a package published before is also at <url>/packages/
	}
	added := []string{}
	type failure struct {
		Version string `json:"version"`
		Error   string `json:"error"`
	}
	failed := []failure{}
	for _, v := range rep.Versions {
		sha := v.Release.ArtifactSHA256
		if _, err := os.Stat(filepath.Join(*packages, sha+".zip")); err == nil {
			continue
		}
		if !v.Listable {
			continue // unsigned, unapproved or blocked: never served, so never fetched
		}
		if _, _, err := r.Get(sha, v.Release.ArtifactSize, v.Release.Source.URL); err != nil {
			failed = append(failed, failure{v.Key(), err.Error()})
			fmt.Fprintf(e.Stderr, "couldn't fetch %s %s (it won't be listed until it can be): %v\n", v.Name, v.Version, err)
			continue
		}
		added = append(added, sha+".zip")
		fmt.Fprintf(e.Stderr, "fetched %s %s → %s.zip\n", v.Name, v.Version, sha)
	}
	if *asJSON {
		return printJSON(e.Stdout, map[string]any{"added": added, "failed": failed})
	}
	for _, a := range added {
		fmt.Fprintln(e.Stdout, a)
	}
	return nil
}

func runBuild(e *Env, args []string) error {
	fs := newFlags(e, "build", "build --out <dir> --packages <dir> [flags]", `
Writes the static site: .nojekyll, CNAME, /.well-known/hearth-registry,
the read API under registry/v1/ (index, embers/<name>/index.html holding
JSON, embers/<name>/<version>, publishers/<handle>, keys.json,
revocations.json), packages/<sha256>.zip and the pages people read.
Every package must be in --packages (with --unlist-missing, a version
whose package isn't is left out). Only versions with valid v1 and v2
approvals are listed. Refuses to build from a registry that doesn't check.
Sign the snapshot afterwards with hlreg snapshot.`)
	repo := fs.String("repo", ".", "the registry repository")
	out := fs.String("out", "", "the folder to write the site to (required; empty, or built by hlreg before)")
	packages := fs.String("packages", "", "folder holding every listed version's <sha256>.zip (required)")
	asJSON := fs.Bool("json", false, "print what was listed as JSON")
	unlistMissing := fs.Bool("unlist-missing", false, "leave out a version whose package isn't in --packages (a warning), for deploy")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" || *packages == "" {
		return usageErr("--out and --packages are required")
	}
	m, err := site.Load(check.Options{RepoDir: *repo, Packages: &fetch.Resolver{Dir: *packages, Offline: true}, UnlistMissing: *unlistMissing})
	if err != nil {
		return err
	}
	if err := site.Build(site.Options{RepoDir: *repo, OutDir: *out, PackagesDir: *packages}, m); err != nil {
		return err
	}
	var listed []string
	for _, em := range m.Embers {
		for _, l := range em.Versions {
			listed = append(listed, em.Meta.Name+"@"+l.V.Version)
		}
	}
	if *asJSON {
		return printJSON(e.Stdout, map[string]any{"out": *out, "listed": nonNilProblems(listed), "unlisted": nonNilProblems(m.Unlisted)})
	}
	fmt.Fprintf(e.Stdout, "built %s: %d ember(s), %d version(s) listed\n", *out, len(m.Embers), len(listed))
	for _, u := range m.Unlisted {
		fmt.Fprintf(e.Stdout, "  not listed: %s\n", u)
	}
	return nil
}

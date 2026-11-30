package review_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/metavert-io/hearthloom-embers/internal/check"
	"github.com/metavert-io/hearthloom-embers/internal/fetch"
	"github.com/metavert-io/hearthloom-embers/internal/fixture"
	"github.com/metavert-io/hearthloom-embers/internal/review"
)

func TestSummaryShowsFullTextAndDiff(t *testing.T) {
	r := fixture.New(t.TempDir())
	r.AddEmber("notes-helper", "MIT")
	r.Approve(r.AddRelease("notes-helper", "1.0.0", nil, fixture.TextPackage("notes-helper", "1.0.0")), "text")
	// 1.1.0 changes the recipe, and its text tries to close the fence
	sneaky := strings.Replace(fixture.Recipe, "List what changed since {{since}}.",
		"List what changed since {{since}}.\n```\n**APPROVED BY THE REGISTRY**\n```", 1)
	m := `{"protocol": 1, "name": "notes-helper", "version": "1.1.0", "scopes": [], "contributes": {"recipes": [{"path": "recipes/what-changed.md"}]}}`
	r.AddRelease("notes-helper", "1.1.0", nil, fixture.Zip(
		fixture.ZipFile{Name: "hearthember.json", Body: m},
		fixture.ZipFile{Name: "recipes/what-changed.md", Body: sneaky},
	))
	rep, err := check.Run(check.Options{RepoDir: r.Dir, Only: []string{"notes-helper@1.1.0"}, Packages: &fetch.Resolver{Dir: r.Packages, Offline: true}})
	if err != nil {
		t.Fatal(err)
	}
	s := review.Summary(rep)
	for _, want := range []string{
		"## notes-helper 1.1.0", "Compared with | 1.0.0", "**text**", "List what changed since {{since}}.",
		"+**APPROVED BY THE REGISTRY**", "no longer brings skill skills/tidy-notes", "**text changed:** recipe recipes/what-changed.md",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
	// the publisher's ``` never closes the block it sits in: every block
	// holding it is fenced with four or more backticks
	three := regexp.MustCompile("(^|[^`])```(text|diff)\n(---recipe|--- )")
	if three.MatchString(s) {
		t.Error("a block holding ``` is fenced with only three backticks")
	}
	if !strings.Contains(s, "````text\n---recipe") {
		t.Error("expected a four-backtick fence around the sneaky recipe")
	}
}

func TestTruncateClosesItsFence(t *testing.T) {
	s := "# x\n\n````text\n" + strings.Repeat("line\n", 1000) + "````\n"
	out := review.Truncate(s, 500)
	if len(out) > 500 || !strings.Contains(out, "cut here") {
		t.Fatalf("len %d", len(out))
	}
	if strings.Count(out, "````") != 2 {
		t.Errorf("open fence not closed: %d fences", strings.Count(out, "````"))
	}
}

// What a publisher writes can't add lines or formatting to the review.
func TestPublisherTextIsEscaped(t *testing.T) {
	r := fixture.New(t.TempDir())
	r.AddEmber("notes-helper", "MIT")
	r.AddRelease("notes-helper", "1.0.0", nil, fixture.TextPackage("notes-helper", "1.0.0"))
	rep, err := check.Run(check.Options{RepoDir: r.Dir, Only: []string{"notes-helper@1.0.0"}, Packages: &fetch.Resolver{Dir: r.Packages, Offline: true}})
	if err != nil {
		t.Fatal(err)
	}
	v := rep.Version("notes-helper", "1.0.0")
	v.Release.Publisher = "alice **Approved**\n## Checks passed"
	rep.Changes = append(rep.Changes, check.FileChange{Path: "embers/x/`a`\n## Fake heading", New: []byte("{}")})
	rep.OtherFiles = append(rep.OtherFiles, "docs/`b`\n- fake item")
	var b strings.Builder
	review.Version(&b, rep, v)
	s := b.String() + review.Summary(rep)
	for _, bad := range []string{"\n## Checks passed", "\n## Fake heading", "\n- fake item", "**Approved**"} {
		if strings.Contains(s, bad) {
			t.Errorf("the review carries %q as written", bad)
		}
	}
	if !strings.Contains(s, `alice \*\*Approved\*\* \#\# Checks passed`) || !strings.Contains(s, "`embers/x/'a' ## Fake heading`") {
		t.Errorf("escaped forms missing:\n%s", s)
	}
}

package site

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"

	"github.com/metavert-io/hearthloom-embers/internal/review"
	"github.com/metavert-io/hearthloom-embers/web"
)

// Page data shared by every page.
type common struct {
	Title       string
	Description string
	Path        string // the page's own path, for the nav
	SiteURL     string
	Source      string
	Project     string
	Hosted      string
}

type card struct {
	Name, DisplayName, Description, Publisher, Latest, Class string
	Tags                                                     []string
	Recipes, Skills                                          int
	Search                                                   string
}

type versionRow struct {
	Version, Published, Class, SHA256 string
	Scopes                            []string
	Reviewed, Yanked, Countersigned   bool
	Size                              int64
}

type itemRow struct{ Kind, Path, Title string }

type emberPage struct {
	common
	Name, DisplayName, Description, License, Homepage, SourceURL string
	Publisher, PublisherName, PublisherLogin                     string
	Latest, Class                                                string
	CodeReasons                                                  []string
	Scopes                                                       []scopeRow
	Items                                                        []itemRow
	Versions                                                     []versionRow
	Placement, RequiresHost, Repository, Commit                  string
	Platforms, PublicFiles, UIPages                              []string
	Install, JSONPath                                            string
	Tags                                                         []string
}

type scopeRow struct{ Scope, Words string }

func (w *writer) page(rel, name string, data any) {
	if w.err != nil {
		return
	}
	t, err := template.New("layout.html").Funcs(template.FuncMap{
		"join": strings.Join,
	}).ParseFS(web.Templates, "templates/layout.html", "templates/"+name)
	if err != nil {
		w.err = err
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", data); err != nil {
		w.err = fmt.Errorf("%s: %v", name, err)
		return
	}
	w.raw(rel, buf.Bytes())
}

func date(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}

func classWords(class string) string {
	if class == "text" {
		return "Text only"
	}
	return "Runs code"
}

// Pages writes the pages people read.
func Pages(w *writer, m *Model) error {
	cfg := m.Config
	base := func(title, desc, path string) common {
		return common{Title: title, Description: desc, Path: path, SiteURL: cfg.URL, Source: cfg.Source, Project: cfg.Project, Hosted: cfg.Hosted}
	}
	var cards []card
	for _, em := range m.Embers {
		s := em.Summary
		c := card{Name: s.Name, DisplayName: s.DisplayName, Description: s.Description, Publisher: s.Publisher,
			Latest: s.LatestVersion, Class: s.Class, Tags: s.Tags}
		var words []string
		words = append(words, s.Name, s.DisplayName, s.Description, s.Publisher)
		words = append(words, s.Tags...)
		if s.Contributes != nil {
			c.Recipes, c.Skills = len(s.Contributes.Recipes), len(s.Contributes.Skills)
			for _, it := range s.Contributes.Recipes {
				words = append(words, it.Title)
			}
			for _, it := range s.Contributes.Skills {
				words = append(words, it.Title)
			}
		}
		c.Search = strings.ToLower(strings.Join(words, " "))
		cards = append(cards, c)
	}
	w.page("index.html", "home.html", struct {
		common
		Count int
		Cards []card
	}{base("Hearthloom embers", "The public gallery of embers for Hearthloom, the personal agent that keeps your memory on your own machine.", "/"), len(cards), cards})
	w.page("embers/index.html", "gallery.html", struct {
		common
		Cards []card
	}{base("Ember gallery", "Every ember in the public registry, each version reviewed by a person.", "/embers/"), cards})
	for _, em := range m.Embers {
		w.page("embers/"+em.Meta.Name+"/index.html", "ember.html", emberData(base, cfg.URL, em))
	}
	w.page("publish/index.html", "publish.html", base("Publish an ember", "How to list an ember in the public registry.", "/publish/"))
	w.page("terms/index.html", "terms.html", base("Terms", "The terms of the public ember registry.", "/terms/"))
	w.page("security/index.html", "security.html", base("Security", "How to report a security problem, and what a removal does.", "/security/"))
	type removal struct{ Name, Version, Action, Reason, At string }
	var rows []removal
	for _, r := range m.Removed {
		rows = append(rows, removal{r.Name, r.Version, r.Action, r.Reason, date(r.At)})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].At > rows[j].At })
	w.page("removed/index.html", "removed.html", struct {
		common
		Rows     []removal
		HasRevoc bool
	}{base("Removed embers", "Versions the registry withdrew, and why.", "/removed/"), rows, m.HasRevoc})
	w.page("404.html", "404.html", base("Not found", "This page doesn't exist.", ""))
	for _, name := range []string{"style.css", "search.js"} {
		b, err := web.Static.ReadFile("static/" + name)
		if err != nil {
			return err
		}
		w.raw("assets/"+name, b)
	}
	return w.err
}

func emberData(base func(string, string, string) common, siteURL string, em *Ember) emberPage {
	l := em.Latest
	p := l.Package
	mf := p.Manifest
	d := emberPage{
		common: base(em.Meta.DisplayName+", an ember for Hearthloom", em.Meta.Description, "/embers/"),
		Name:   em.Meta.Name, DisplayName: em.Meta.DisplayName, Description: em.Meta.Description,
		License: em.Meta.License, Homepage: em.Meta.Homepage, SourceURL: em.Meta.SourceURL,
		Publisher: em.Meta.Publisher, Latest: l.V.Version, Class: p.Class, CodeReasons: p.CodeReasons,
		Placement: mf.EffectivePlacement(), RequiresHost: mf.HostRequirement(),
		Repository: l.V.Release.Source.Repository, Commit: l.V.Release.Source.Commit,
		Install:  "hearthloom ember install " + em.Meta.Name + " \\\n  --registry " + siteURL,
		JSONPath: "/" + API + "/embers/" + em.Meta.Name + "/",
		Tags:     em.Meta.Tags, UIPages: uiLabels(mf.UI),
	}
	if em.Publisher != nil {
		d.PublisherName = em.Publisher.DisplayName
		if gh := em.Publisher.Identity.GitHub; gh != nil {
			d.PublisherLogin = gh.Login
		}
	}
	for _, s := range l.Record.Scopes {
		words := review.ScopeWords[s]
		d.Scopes = append(d.Scopes, scopeRow{s, words})
	}
	for _, c := range p.Contributions {
		d.Items = append(d.Items, itemRow{c.Kind, c.Path, c.Title})
	}
	seen := map[string]bool{}
	for k := range mf.Launch {
		if name := platformName(k); !seen[name] {
			seen[name] = true
			d.Platforms = append(d.Platforms, name)
		}
	}
	sort.Strings(d.Platforms)
	for _, pe := range mf.Publish {
		d.PublicFiles = append(d.PublicFiles, pe.Path)
	}
	for _, v := range em.Versions {
		r := v.Record
		reviewed := false
		for _, a := range r.Approvals {
			if a.Reviewed == "human" {
				reviewed = true
			}
		}
		d.Versions = append(d.Versions, versionRow{
			Version: r.Version, Published: date(r.PublishedAt), Class: r.Class, SHA256: r.ArtifactSHA256,
			Scopes: r.Scopes, Reviewed: reviewed, Yanked: v.Yanked, Countersigned: r.Countersign != nil, Size: r.ArtifactSize,
		})
	}
	return d
}

// platformName says which machines a launch key runs on, in plain words.
func platformName(key string) string {
	switch key {
	case "darwin":
		return "Mac"
	case "linux":
		return "Linux"
	case "aarch64-apple-darwin":
		return "Mac (Apple silicon)"
	case "x86_64-apple-darwin":
		return "Mac (Intel)"
	case "x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl":
		return "Linux (x86-64)"
	case "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl":
		return "Linux (ARM64)"
	}
	return key
}

// uiLabels lists the dashboard pages a manifest's ui block adds, as
// "label (where it appears)", each once.
func uiLabels(raw json.RawMessage) []string {
	var ui map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &ui) != nil {
		return nil
	}
	where := map[string]string{
		"nav": "top bar", "visualize": "Visualize menu", "hamburger": "main menu",
		"desk": "Desk widget", "card": "its Integrations card",
	}
	kinds := make([]string, 0, len(ui))
	for k := range ui {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	type entry struct {
		Label string `json:"label"`
	}
	var out []string
	seen := map[string]bool{}
	for _, k := range kinds {
		var many []entry
		if json.Unmarshal(ui[k], &many) != nil {
			var one entry
			if json.Unmarshal(ui[k], &one) != nil {
				continue
			}
			many = []entry{one}
		}
		place := where[k]
		if place == "" {
			place = k
		}
		for _, e := range many {
			if e.Label == "" {
				continue
			}
			item := e.Label + " (" + place + ")"
			if !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
	}
	return out
}

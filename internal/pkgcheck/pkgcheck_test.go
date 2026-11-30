package pkgcheck_test

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"io/fs"
	"strings"
	"testing"

	"github.com/metavert-io/hearthloom-embers/internal/fixture"
	"github.com/metavert-io/hearthloom-embers/internal/pkgcheck"
)

const manifest = `{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": []}`

func inspect(files ...fixture.ZipFile) *pkgcheck.Package {
	return pkgcheck.Inspect(fixture.Zip(files...), pkgcheck.DefaultLimits)
}

func hasError(p *pkgcheck.Package, sub string) bool {
	for _, e := range p.Errors {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func mustFail(t *testing.T, p *pkgcheck.Package, sub string) {
	t.Helper()
	if !hasError(p, sub) {
		t.Fatalf("want an error containing %q, got %q", sub, p.Errors)
	}
}

func TestZipSafety(t *testing.T) {
	m := fixture.ZipFile{Name: "hearthember.json", Body: manifest}
	cases := map[string]struct {
		files []fixture.ZipFile
		want  string
	}{
		"traversal":         {[]fixture.ZipFile{m, {Name: "../evil", Body: "x"}}, "segment"},
		"nested traversal":  {[]fixture.ZipFile{m, {Name: "ui/../../evil", Body: "x"}}, "segment"},
		"absolute":          {[]fixture.ZipFile{m, {Name: "/etc/evil", Body: "x"}}, "absolute"},
		"backslash":         {[]fixture.ZipFile{m, {Name: "ui\\..\\evil", Body: "x"}}, "backslash"},
		"drive letter":      {[]fixture.ZipFile{m, {Name: "C:/evil", Body: "x"}}, "drive letter"},
		"symlink":           {[]fixture.ZipFile{m, {Name: "ui/link", Body: "/etc/passwd", Mode: fs.ModeSymlink | 0o777}}, "symbolic link"},
		"duplicate":         {[]fixture.ZipFile{m, {Name: "a.txt", Body: "1"}, {Name: "a.txt", Body: "2"}}, "same name"},
		"case duplicate":    {[]fixture.ZipFile{m, {Name: "A.txt", Body: "1"}, {Name: "a.txt", Body: "2"}}, "apart from case"},
		"file and folder":   {[]fixture.ZipFile{m, {Name: "ui", Body: "1"}, {Name: "ui/x.html", Body: "2"}}, "both a file and a folder"},
		"control character": {[]fixture.ZipFile{m, {Name: "ui/a\u202eb.html", Body: "x"}}, "invisible"},
		"no manifest":       {[]fixture.ZipFile{{Name: "README", Body: "x"}}, "no hearthember.json"},
		"two manifests":     {[]fixture.ZipFile{m, {Name: "hearthplugin.json", Body: manifest}}, "both"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) { mustFail(t, inspect(c.files...), c.want) })
	}
}

func TestZipLimits(t *testing.T) {
	m := fixture.ZipFile{Name: "hearthember.json", Body: manifest}
	big := fixture.ZipFile{Name: "bin/big", Body: strings.Repeat("a", 5000)}
	lim := pkgcheck.Limits{MaxPackageBytes: 1 << 20, MaxEntries: 3, MaxEntryBytes: 4096, MaxTotalBytes: 1 << 20}
	mustFail(t, pkgcheck.Inspect(fixture.Zip(m, big), lim), "inflates past 4096")
	lim.MaxEntryBytes = 1 << 20
	lim.MaxTotalBytes = 6000
	mustFail(t, pkgcheck.Inspect(fixture.Zip(m, big, fixture.ZipFile{Name: "bin/big2", Body: strings.Repeat("b", 5000)}), lim), "inflates past 6000")
	lim.MaxTotalBytes = 1 << 20
	mustFail(t, pkgcheck.Inspect(fixture.Zip(m, big, big, big, big), lim), "entries")
	lim.MaxPackageBytes = 100
	mustFail(t, pkgcheck.Inspect(fixture.Zip(m, big), lim), "the most this registry takes")
	mustFail(t, pkgcheck.Inspect([]byte("not a zip at all"), pkgcheck.DefaultLimits), "not a readable zip")
}

// rawZip writes an entry whose header lies about its size or says it's
// encrypted.
func rawZip(t *testing.T, name string, body []byte, claimed uint64, flags uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	mw, _ := w.Create("hearthember.json")
	mw.Write([]byte(manifest))
	h := &zip.FileHeader{Name: name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(body),
		CompressedSize64: uint64(len(body)), UncompressedSize64: claimed, Flags: flags}
	rw, err := w.CreateRaw(h)
	if err != nil {
		t.Fatal(err)
	}
	rw.Write(body)
	w.Close()
	return buf.Bytes()
}

func TestZipHeadersAreNotTrusted(t *testing.T) {
	p := pkgcheck.Inspect(rawZip(t, "bin/x", []byte("hello"), 2, 0), pkgcheck.DefaultLimits)
	if p.OK() {
		t.Fatal("an entry whose header understates its size was accepted")
	}
	mustFail(t, pkgcheck.Inspect(rawZip(t, "bin/x", []byte("hello"), 5, 0x1), pkgcheck.DefaultLimits), "encrypted")
}

func TestNestedRootAndManifestRules(t *testing.T) {
	p := inspect(
		fixture.ZipFile{Name: "x/hearthember.json", Body: `{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": ["ingest"], "launch": {"darwin": "bin/x"}}`},
		fixture.ZipFile{Name: "x/bin/x", Body: "#!/bin/sh\n", Mode: 0o755},
	)
	if !p.OK() || p.Root != "x/" || p.Class != "code" {
		t.Fatalf("nested root: ok=%v root=%q class=%q errors=%v", p.OK(), p.Root, p.Class, p.Errors)
	}
	bad := func(m string, want string, extra ...fixture.ZipFile) {
		t.Helper()
		mustFail(t, inspect(append([]fixture.ZipFile{{Name: "hearthember.json", Body: m}}, extra...)...), want)
	}
	bad(`{"protocol": 2, "name": "x", "version": "1.0.0"}`, "protocol")
	bad(`{"protocol": 1, "name": "X_Y", "version": "1.0.0"}`, "name")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": ["admin"]}`, "scope \"admin\"")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": ["mail.watch"]}`, "scope \"mail.watch\"")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": ["read", "read"]}`, "twice")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "launch": {"darwin": "x"}}`, "under bin/", fixture.ZipFile{Name: "x", Body: "a"})
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "launch": {"darwin": "bin/../x"}}`, "under bin/")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "launch": {"darwin": "bin/missing"}}`, "isn't in the package")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "publish": [{"path": "/etc/x", "file": "a"}]}`, "/.well-known/")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "name": "y"}`, "twice")
	bad(`{"protocol": 1, "name": "x", "version": "1.0.0", "placement": "moon"}`, "placement")
}

func TestTextChecks(t *testing.T) {
	bad := map[string]string{
		"bidi override":   "ok \u202e evil",
		"zero width":      "a\u200bb",
		"tag characters":  "hi\U000e0041\U000e0042",
		"private use":     "x\ue000",
		"control":         "bell\a",
		"line separator":  "a\u2028b",
		"lone selector":   "a\ufe0fb",
		"selector chain":  "\u26a0\ufe0f\ufe0f",
		"invalid utf-8":   "ab\xffcd",
		"isolate":         "\u2066x\u2069",
		"byte order mark": "\ufeffhello",
	}
	for name, text := range bad {
		if len(pkgcheck.CheckText([]byte(text))) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
	good := []string{"plain text\twith tabs\r\n", "warning ⚠️ sign", "family 👨‍👩‍👧 emoji", "keycap 1️⃣", "Ünïcödé — “quotes”", "flag 🏳️‍🌈"}
	for _, text := range good {
		if probs := pkgcheck.CheckText([]byte(text)); len(probs) > 0 {
			t.Errorf("%q flagged: %v", text, probs)
		}
	}
	p := pkgcheck.CheckText([]byte("line one\nline \u200b two"))
	if len(p) != 1 || p[0].Line != 2 || p[0].Col != 6 {
		t.Errorf("position: %+v", p)
	}
}

func TestContributionsAndClass(t *testing.T) {
	p := pkgcheck.Inspect(fixture.TextPackage("notes-helper", "1.0.0"), pkgcheck.DefaultLimits)
	if !p.OK() {
		t.Fatal(p.Errors)
	}
	if p.Class != "text" || len(p.Contributions) != 2 {
		t.Fatalf("class %s, %d contributions", p.Class, len(p.Contributions))
	}
	if p.Contributions[0].Title != "what changed" || p.Contributions[1].Title != "tidy-notes" {
		t.Errorf("titles: %q, %q", p.Contributions[0].Title, p.Contributions[1].Title)
	}
	base := `{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": [], "contributes": {"skills": [{"path": "skills/s"}]}`
	skill := fixture.ZipFile{Name: "skills/s/SKILL.md", Body: fixture.Skill}
	classOf := func(m string, extra ...fixture.ZipFile) *pkgcheck.Package {
		return inspect(append([]fixture.ZipFile{{Name: "hearthember.json", Body: m}, skill}, extra...)...)
	}
	for name, c := range map[string]*pkgcheck.Package{
		"scripts folder":  classOf(base+`}`, fixture.ZipFile{Name: "skills/s/scripts/run.txt", Body: "x"}),
		"Scripts folder":  classOf(base+`}`, fixture.ZipFile{Name: "skills/s/Scripts/run.txt", Body: "x"}),
		"executable file": classOf(base+`}`, fixture.ZipFile{Name: "skills/s/helper", Body: "x", Mode: 0o755}),
		"python file":     classOf(base+`}`, fixture.ZipFile{Name: "skills/s/tool.py", Body: "print(1)"}),
		"ui":              classOf(base+`, "ui": {"nav": {"label": "x", "page": "a.html"}}}`, fixture.ZipFile{Name: "ui/a.html", Body: "x"}),
		"publish":         classOf(base + `, "publish": [{"path": "/.well-known/x", "file": "x"}]}`),
		"tools":           classOf(`{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": [], "contributes": {"skills": [{"path": "skills/s"}], "tools": [{"name": "t"}]}}`),
	} {
		if !c.OK() || c.Class != "code" {
			t.Errorf("%s: class %s errors %v", name, c.Class, c.Errors)
		}
	}
	if c := classOf(base + `, "ui": null}`); c.Class != "text" {
		t.Errorf("ui: null should read as no ui, got %s (%v)", c.Class, c.CodeReasons)
	}
	// a field in another case would hide a code block from Go's decoder, never from a node's
	mustFail(t, classOf(base+`, "tools": [{"name": "t"}], "Tools": null}`), "differ only by case")
	mustFail(t, classOf(base+`, "launch": {"darwin": "bin/x"}, "Launch": null}`), "differ only by case")
	mustFail(t, classOf(`{"protocol": 1, "name": "x", "version": "1.0.0", "scopes": [], "contributes": {"skills": [{"path": "skills/s"}], "Tools": [{"name": "t"}]}}`), `must be written "tools"`)
	// text checks fail closed
	mustFail(t, classOf(base+`}`, fixture.ZipFile{Name: "skills/s/notes.md", Body: "rm -rf ~\rjust a note"}), "carriage return")
	mustFail(t, classOf(base+`}`, fixture.ZipFile{Name: "skills/s/notes.md", Body: "ok\x00\xffhidden"}), "isn't plain UTF-8")
	mustFail(t, classOf(base+`}`, fixture.ZipFile{Name: "skills/s/README", Body: "\xff\xfe"}), "isn't plain UTF-8")
	if c := classOf(base+`}`, fixture.ZipFile{Name: "skills/s/notes.md", Body: "windows\r\nline ends\r\n"}); !c.OK() {
		t.Errorf("CRLF line ends: %v", c.Errors)
	}
	if c := classOf(base+`}`, fixture.ZipFile{Name: "skills/s/logo.png", Body: "\x89PNG\r\n\x1a\n\x00\xff"}); !c.OK() || c.Class != "text" {
		t.Errorf("a binary image stays allowed: %s %v", c.Class, c.Errors)
	}
	mustFail(t, classOf(base+`}`, fixture.ZipFile{Name: "skills/s/notes.md", Body: "hidden\u200binstruction"}), "invisible")
	mustFail(t, classOf(base+`}`, fixture.ZipFile{Name: "skills/s/big.md", Body: strings.Repeat("a", pkgcheck.ContributionBytes+1)}), "the most is")
	mustFail(t, inspect(fixture.ZipFile{Name: "hearthember.json", Body: base + `}`}, fixture.ZipFile{Name: "skills/s/SKILL.md", Body: "no front matter"}), "front matter")
	mustFail(t, inspect(fixture.ZipFile{Name: "hearthember.json", Body: `{"protocol": 1, "name": "x", "version": "1.0.0", "contributes": {"recipes": [{"path": "r.md"}]}}`}, fixture.ZipFile{Name: "r.md", Body: "---recipe\nneeds: fly\n---\nGo."}), "can't be read")
	mustFail(t, inspect(fixture.ZipFile{Name: "hearthember.json", Body: `{"protocol": 1, "name": "x", "version": "1.0.0", "contributes": {"recipes": [{"path": "../r.md"}]}}`}), "a path inside the package")
}

func TestRecipeParser(t *testing.T) {
	if _, err := pkgcheck.ParseRecipe(fixture.Recipe); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"no block":       "Just do it.",
		"unknown line":   "---recipe\ncolour: red\n---\nGo.",
		"unused field":   "---recipe\nfield: a | A\n---\nGo.",
		"undefined":      "---recipe\n---\nGo to {{place}}.",
		"bad schedule":   "---recipe\nschedule: hourly\n---\nGo.",
		"bad check":      "---recipe\ncheck: script run.sh @ abc\n---\nGo.",
		"choice options": "---recipe\nfield: c | C | choice\n---\nPick {{c}}.",
		"no text":        "---recipe\nsummary: x\n---\n",
	} {
		if _, err := pkgcheck.ParseRecipe(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

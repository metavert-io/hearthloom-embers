package pkgcheck

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// ActionClasses are the kinds of action a node's agent policy governs; a
// recipe's `needs` names some of them (hearthloom-core store ACTION_CLASSES).
var ActionClasses = []string{"read", "write_record", "communicate", "schedule", "spend", "files", "web", "friends", "other"}

// Recipe is what the review shows of an agent recipe.
type Recipe struct {
	Summary  string
	Needs    []string
	Agent    string
	Report   string
	Schedule string
	Fields   []string
	Checks   []string
	Skills   []string
	Tools    []string
	Template string
}

// ParseRecipe reads a recipe the way a node does (hearthloom-core
// recipe.rs): a `---recipe` block of `name: value` lines, then the
// objective's text with `{{key}}` placeholders. Anything a node would
// refuse is an error here, so a package never reaches review that a node
// would refuse at install.
func ParseRecipe(body string) (*Recipe, error) {
	rest, ok := strings.CutPrefix(strings.TrimLeft(body, " \t\r\n"), "---recipe")
	if !ok {
		return nil, errors.New("a recipe opens with a ---recipe block")
	}
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return nil, errors.New("the ---recipe block needs a closing --- line")
	}
	block, after := rest[:end], rest[end+4:]
	r := &Recipe{Template: strings.TrimRight(strings.TrimLeft(after, "\r\n"), " \t\r\n")}
	list := func(v string) []string {
		var out []string
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	var keys []string
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("a recipe line is `name: value`: %q", line)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "summary":
			r.Summary = v
		case "needs":
			for _, n := range list(v) {
				if !contains(ActionClasses, n) {
					return nil, fmt.Errorf("%q isn't a kind of action (one of: %s)", n, strings.Join(ActionClasses, ", "))
				}
				if !contains(r.Needs, n) {
					r.Needs = append(r.Needs, n)
				}
			}
		case "agent":
			r.Agent = v
		case "report":
			r.Report = v
		case "schedule":
			if err := checkSchedule(v); err != nil {
				return nil, err
			}
			r.Schedule = v
		case "field":
			key, err := checkField(v)
			if err != nil {
				return nil, err
			}
			if contains(keys, key) {
				return nil, fmt.Errorf("the field %q is named twice", key)
			}
			keys = append(keys, key)
			r.Fields = append(r.Fields, v)
		case "check":
			if err := checkCheck(v); err != nil {
				return nil, err
			}
			r.Checks = append(r.Checks, v)
		case "skill":
			r.Skills = append(r.Skills, list(v)...)
		case "tool":
			r.Tools = append(r.Tools, list(v)...)
		default:
			return nil, fmt.Errorf("%q isn't a recipe line (summary, needs, agent, field, check, report, schedule, skill, tool)", k)
		}
	}
	if r.Template == "" {
		return nil, errors.New("a recipe needs the objective's text after its block")
	}
	if len(r.Fields) > 20 || len(r.Checks) > 10 {
		return nil, errors.New("a recipe holds at most 20 fields and 10 checks")
	}
	used := placeholders(r.Template)
	for _, u := range used {
		if !contains(keys, u) {
			return nil, fmt.Errorf("the text uses {{%s}}, which no field defines", u)
		}
	}
	for _, k := range keys {
		if !contains(used, k) {
			return nil, fmt.Errorf("the field %q is never used in the text", k)
		}
	}
	return r, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func placeholders(text string) []string {
	var out []string
	rest := text
	for {
		i := strings.Index(rest, "{{")
		if i < 0 {
			return out
		}
		after := rest[i+2:]
		j := strings.Index(after, "}}")
		if j < 0 {
			return out
		}
		key := strings.TrimSpace(after[:j])
		if !contains(out, key) {
			out = append(out, key)
		}
		rest = after[j+2:]
	}
}

func validKey(k string) bool {
	if len(k) < 1 || len(k) > 40 {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func checkField(spec string) (string, error) {
	parts := strings.Split(spec, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	key := parts[0]
	if !validKey(key) {
		return "", fmt.Errorf("a field's name is 1–40 of a-z, 0-9 and _: %q", key)
	}
	kind := "text"
	if len(parts) > 2 {
		kind = parts[2]
	}
	if !contains([]string{"text", "longtext", "number", "date", "choice"}, kind) {
		return "", fmt.Errorf("a field is text, longtext, number, date or choice, not %q", kind)
	}
	hasOptions := false
	for _, extra := range parts[min(3, len(parts)):] {
		switch {
		case extra == "optional":
		case kind == "choice" && !hasOptions:
			for _, o := range strings.Split(extra, ",") {
				if strings.TrimSpace(o) != "" {
					hasOptions = true
				}
			}
		case extra != "":
			return "", fmt.Errorf("the field %q has an extra part %q", key, extra)
		}
	}
	if kind == "choice" && !hasOptions {
		return "", fmt.Errorf("the choice field %q lists its options", key)
	}
	return key, nil
}

func checkRelPath(p string) error {
	ok := p != "" && len([]rune(p)) <= 200 && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~") &&
		!strings.Contains(p, "\\") && !strings.Contains(p, "\x00")
	if ok {
		for _, part := range strings.Split(p, "/") {
			if part == "" || part == ".." {
				ok = false
			}
		}
	}
	if !ok {
		return fmt.Errorf("a file check names a path inside the working folder (relative, no `..`): %q", p)
	}
	return nil
}

func checkCheck(spec string) error {
	spec = strings.TrimSpace(spec)
	kind, rest := spec, ""
	if i := strings.IndexFunc(spec, unicode.IsSpace); i >= 0 {
		kind, rest = spec[:i], strings.TrimSpace(spec[i:])
	}
	switch kind {
	case "file":
		return checkRelPath(rest)
	case "owner":
		if rest == "" || len([]rune(rest)) > 300 {
			return errors.New("an owner check asks one question of up to 300 characters")
		}
		return nil
	case "script":
		i := strings.LastIndex(rest, "@")
		if i < 0 {
			return errors.New("a script check names its commit: `script <path> @ <commit>`")
		}
		path, commit := strings.TrimSpace(rest[:i]), strings.TrimSpace(rest[i+1:])
		if err := checkRelPath(path); err != nil {
			return err
		}
		if len(commit) != 40 && len(commit) != 64 {
			return fmt.Errorf("a script check's commit is its full id (40 or 64 lowercase hex), not %q", commit)
		}
		for _, c := range commit {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return fmt.Errorf("a script check's commit is its full id (40 or 64 lowercase hex), not %q", commit)
			}
		}
		return nil
	}
	return fmt.Errorf("a check is `file <path>`, `owner <question>` or `script <path> @ <commit>`, not %q", kind)
}

func checkSchedule(spec string) error {
	words := strings.Fields(spec)
	at := func(s string) error {
		h, m, ok := strings.Cut(s, ":")
		hi, e1 := strconv.Atoi(h)
		mi, e2 := strconv.Atoi(m)
		if !ok || e1 != nil || e2 != nil || hi < 0 || hi >= 24 || mi < 0 || mi >= 60 || len(m) > 2 {
			return errors.New("a time is HH:MM")
		}
		return nil
	}
	days := []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
	switch {
	case len(words) == 2 && words[0] == "daily":
		return at(words[1])
	case len(words) == 3 && words[0] == "weekly" && contains(days, strings.ToLower(words[1])):
		return at(words[2])
	case len(words) == 3 && words[0] == "every" && (words[2] == "hours" || words[2] == "hour"):
		n, err := strconv.Atoi(words[1])
		if err != nil || n < 1 || n > 168 {
			return errors.New("every N hours, N from 1 to 168")
		}
		return nil
	}
	return errors.New("a schedule is `daily 09:00`, `weekly mon 09:00` or `every 6 hours`")
}

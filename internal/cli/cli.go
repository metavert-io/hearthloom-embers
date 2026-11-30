// Package cli is hlreg's command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/metavert-io/hearthloom-embers/internal/jsonx"
)

// ErrUsage marks a usage error (exit 2).
var ErrUsage = errors.New("usage")

// Env lets tests replace the process environment and streams.
type Env struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Unsetenv       func(string) error
	// StdoutIsTerminal says whether stdout is a terminal (keys new).
	StdoutIsTerminal func() bool
	// TTYPath is where approve reads its confirmation ("/dev/tty").
	TTYPath string
	Now     func() time.Time
}

// DefaultEnv is the real process.
func DefaultEnv() *Env {
	return &Env{
		Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Unsetenv: os.Unsetenv,
		StdoutIsTerminal: func() bool { return isTerminal(os.Stdout) },
		TTYPath:          "/dev/tty",
		Now:              time.Now,
	}
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type command struct {
	name    string
	summary string
	run     func(e *Env, args []string) error
}

func commands() []command {
	return []command{
		{"check", "check the registry's source (pull request CI)", runCheck},
		{"fetch", "download every release's package that a package folder lacks", runFetch},
		{"build", "write the static site", runBuild},
		{"approve", "review a version and sign its approvals (maintainer, at a terminal)", runApprove},
		{"keys", "make and sign the registry's keys (root-init, new, sign)", runKeys},
		{"snapshot", "sign snapshot.json for a built site", runSnapshot},
		{"revoke", "add a removal to removed.json", runRevoke},
		{"revocations", "sign revocations.json (revocations sign)", runRevocations},
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "hlreg — tooling for the Hearthloom public ember registry")
	fmt.Fprintln(w, "\nUsage: hlreg <command> [flags]   (hlreg <command> -h for its flags)")
	fmt.Fprintln(w, "\nCommands:")
	for _, c := range commands() {
		fmt.Fprintf(w, "  %-12s %s\n", c.name, c.summary)
	}
}

// Main runs hlreg and returns the exit code.
func Main(e *Env, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(e.Stdout)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	for _, c := range commands() {
		if c.name != args[0] {
			continue
		}
		err := c.run(e, args[1:])
		switch {
		case err == nil:
			return 0
		case errors.Is(err, flag.ErrHelp):
			return 0
		case errors.Is(err, ErrUsage):
			fmt.Fprintf(e.Stderr, "hlreg %s: %v\n", c.name, err)
			return 2
		case errors.Is(err, errFailed):
			return 1
		default:
			fmt.Fprintf(e.Stderr, "hlreg %s: %v\n", c.name, err)
			return 1
		}
	}
	fmt.Fprintf(e.Stderr, "hlreg: unknown command %q\n\n", args[0])
	usage(e.Stderr)
	return 2
}

// errFailed means the command already said why it failed.
var errFailed = errors.New("failed")

func usageErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUsage, fmt.Sprintf(format, a...))
}

// newFlags makes a flag set whose -h prints the command's usage line,
// description and flags.
func newFlags(e *Env, name, synopsis, about string) *flag.FlagSet {
	fs := flag.NewFlagSet("hlreg "+name, flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(e.Stderr, "Usage: hlreg %s\n\n%s\n\nFlags:\n", synopsis, strings.TrimSpace(about))
		fs.PrintDefaults()
	}
	return fs
}

// parse parses flags and positional arguments in any order. Everything
// after a lone -- is positional, however it looks.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	args, after := splitAtTerminator(fs, args)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return nil, err
	}
	return append(pos, after...), nil
}

// splitAtTerminator finds the -- that ends the flags, stepping over each
// flag's value the way package flag reads it (a flag that takes a value
// and has no = takes the next argument, even one spelled --).
func splitAtTerminator(fs *flag.FlagSet, args []string) (before, after []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return args[:i], args[i+1:]
		}
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if f := fs.Lookup(name); f != nil {
			if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
				continue
			}
			i++ // its value
		}
	}
	return args, nil
}

func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", ErrUsage, err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// parseDuration reads Go durations plus a `d` (days) suffix.
func parseDuration(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		if _, err := fmt.Sscanf(d, "%d", &n); err != nil || n <= 0 || fmt.Sprint(n) != d {
			return 0, fmt.Errorf("%q isn't a duration like 7d or 12h", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	dur, err := time.ParseDuration(s)
	if err != nil || dur <= 0 {
		return 0, fmt.Errorf("%q isn't a duration like 7d or 12h", s)
	}
	return dur, nil
}

func printJSON(w io.Writer, v any) error {
	b, err := jsonx.Pretty(v)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// secretFromEnv reads a key from the environment and removes it there,
// so nothing this process starts inherits it.
func secretFromEnv(e *Env, name string) (string, error) {
	v := e.Getenv(name)
	if e.Unsetenv != nil {
		_ = e.Unsetenv(name)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("%s isn't set: this command reads its key from that environment variable only (for example through your secret store's exec wrapper)", name)
	}
	return v, nil
}

func sortedStrings(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

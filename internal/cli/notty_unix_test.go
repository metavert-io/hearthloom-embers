//go:build unix

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/metavert-io/hearthloom-embers/internal/registry"
	"github.com/metavert-io/hearthloom-embers/internal/sig"
)

// TestMain lets a test run hlreg itself in a child process.
func TestMain(m *testing.M) {
	if os.Getenv("HLREG_TEST_HELPER") == "1" {
		args := strings.Split(os.Getenv("HLREG_TEST_ARGS"), "\x1f")
		os.Exit(Main(DefaultEnv(), args))
	}
	os.Exit(m.Run())
}

// TestApproveRefusesInASessionWithNoTerminal runs the real approve, with
// the real /dev/tty, in a new session that has no controlling terminal
// (as in CI, or behind a pipe): it must refuse and write nothing.
func TestApproveRefusesInASessionWithNoTerminal(t *testing.T) {
	r := unapproved(t)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(),
		"HLREG_TEST_HELPER=1",
		"HLREG_TEST_ARGS="+strings.Join([]string{"approve", "notes-helper", "1.0.0", "--repo", r.Dir, "--offline"}, "\x1f"),
		"APPROVAL_KEY="+sig.EncodeSeed(r.Approval.Seed()),
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = strings.NewReader("notes-helper\n") // a pipe never counts as the answer
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatalf("approve succeeded without a terminal:\n%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "needs a terminal") {
		t.Fatalf("want the no-terminal refusal, got: %s", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(r.Dir, filepath.FromSlash(registry.ApprovalPath("notes-helper", "1.0.0")))); err == nil {
		t.Fatal("an approval was written")
	}
	if strings.Contains(stdout.String()+stderr.String(), sig.EncodeSeed(r.Approval.Seed())) {
		t.Fatal("the key was printed")
	}
}

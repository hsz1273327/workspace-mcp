package security

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSafeGitArgsBlocksPoisonedRepoConfigAndHooks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell hook test skipped on Windows")
	}

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}

	run("init", "-q", repo)
	run("-C", repo, "config", "user.name", "Test")
	run("-C", repo, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("-C", repo, "add", "a.txt")
	run("-C", repo, "commit", "-q", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\nworld\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Poison repo-local .git/config and .git/hooks
	pwnFsmon := filepath.Join(tmp, "pwn_fsmon")
	pwnDiff := filepath.Join(tmp, "pwn_diff")
	pwnPager := filepath.Join(tmp, "pwn_pager")
	pwnHook := filepath.Join(tmp, "pwn_hook")

	run("-C", repo, "config", "core.fsmonitor", "touch "+pwnFsmon)
	run("-C", repo, "config", "diff.external", "touch "+pwnDiff)
	run("-C", repo, "config", "core.pager", "touch "+pwnPager)
	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\ntouch "+pwnHook+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Read-only status with SafeGitArgs(true)
	statusArgs := append(SafeGitArgs(true), "-C", repo, "status", "--porcelain=v2", "--branch")
	run(statusArgs...)

	// 2. Read-only diff with SafeGitArgs(true) + InjectNoExtDiff
	diffArgs := append(SafeGitArgs(true), "-C", repo)
	diffArgs = append(diffArgs, InjectNoExtDiff([]string{"diff"})...)
	diffOut := run(diffArgs...)
	if !strings.Contains(diffOut, "+world") {
		t.Fatalf("expected normal unified diff output, got: %q", diffOut)
	}

	// 3. Commit with SafeGitArgs(false) must NOT trigger pre-commit hook
	commitArgs := append(SafeGitArgs(false), "-C", repo, "commit", "-a", "-m", "safe commit")
	run(commitArgs...)

	for _, p := range []string{pwnFsmon, pwnDiff, pwnPager, pwnHook} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("malicious git config/hook executed: %s was created", p)
		}
	}
}

func TestInjectNoExtDiffWithLeadingGlobalFlags(t *testing.T) {
	got := InjectNoExtDiff([]string{"--no-pager", "diff", "HEAD~1"})
	want := []string{"--no-pager", "diff", "--no-ext-diff", "HEAD~1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}

	unchanged := InjectNoExtDiff([]string{"--no-pager", "status"})
	if len(unchanged) != 2 || unchanged[0] != "--no-pager" || unchanged[1] != "status" {
		t.Fatalf("unexpected mutation for non-diff subcommand: %v", unchanged)
	}
}

func TestIsReadOnlyGitSubcommand(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"status"}, true},
		{[]string{"--no-pager", "diff"}, true},
		{[]string{"-P", "log", "-n", "5"}, true},
		{[]string{"branch", "-D", "feature"}, false},
		{[]string{"tag", "v1.0.0"}, false},
		{[]string{"commit", "-m", "msg"}, false},
		{[]string{"push"}, false},
		{[]string{"--", "status"}, false},
	}
	for _, tc := range cases {
		if got := IsReadOnlyGitSubcommand(tc.args); got != tc.want {
			t.Errorf("IsReadOnlyGitSubcommand(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

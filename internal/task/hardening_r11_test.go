package task

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestControlCLIPolicy_GitLongFlagAbbreviationsBlocked(t *testing.T) {
	pol := compileControlCLIPolicy(DefaultControlCLIPolicy())

	blockedCases := [][]string{
		{"fetch", "origin", "--upl=/tmp/evil"},
		{"fetch", "origin", "--upload-=/tmp/evil"},
		{"fetch", "origin", "--u=/tmp/evil"},
		{"push", "origin", "--rece=/tmp/evil"},
		{"push", "origin", "--rec", "/tmp/evil"},
		{"rebase", "--ex=id", "main"},
		{"diff", "--no-in", "/etc/passwd", "/dev/null"},
		{"diff", "--out=/tmp/pwn"},
		{"grep", "--open-files", "secret"},
		{"diff", "--ext-d"},
		{"--git-d=/tmp/repo", "status"},
		{"--work-t=/tmp", "status"},
	}
	for _, args := range blockedCases {
		if err := pol.validateGitArgs(args); err == nil {
			t.Fatalf("expected git args %v to be blocked, got nil", args)
		}
	}

	allowedCases := [][]string{
		{"log", "--graph", "--oneline", "--grep=fix", "--stat", "--no-merges"},
		{"status", "--short", "--untracked-files=all"},
		{"push", "--set-upstream", "origin", "main"},
		{"diff", "--cached", "--word-diff"},
		{"log", "--", "--upl=/tmp/literal-filename"},
	}
	for _, args := range allowedCases {
		if err := pol.validateGitArgs(args); err != nil {
			t.Fatalf("expected safe git args %v to be allowed, got: %v", args, err)
		}
	}
}

func TestControlCLIPolicy_ExtraDeniedShortAndLongFlagsAfterSubcommand(t *testing.T) {
	base := DefaultControlCLIPolicy()
	base.ExtraDeniedGitFlags = []string{"-G", "--custom-danger"}
	pol := compileControlCLIPolicy(base)

	for _, args := range [][]string{
		{"log", "-G", "secret"},
		{"log", "-Gsecret"},
		{"log", "--custom-danger"},
		{"log", "--custom-d=1"},
	} {
		if err := pol.validateGitArgs(args); err == nil {
			t.Fatalf("expected extra denied git args %v to be blocked, got nil", args)
		}
	}

	// After `--`, literals matching denied flags must still be allowed.
	if err := pol.validateGitArgs([]string{"log", "--", "-G", "--custom-d"}); err != nil {
		t.Fatalf("expected args after -- to be allowed, got: %v", err)
	}
}

func TestReserveSyncSlot_BlocksConcurrentSyncAndBGTasks(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 65536, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})

	release, busy, err := mgr.reserveSyncSlot(repoRoot)
	if err != nil || busy {
		t.Fatalf("reserveSyncSlot failed: busy=%v err=%v", busy, err)
	}

	// Concurrent synchronous command must be rejected while sync lifecycle slot is held.
	if _, syncErr := mgr.beginSyncActivity(repoRoot); syncErr == nil || !strings.Contains(syncErr.Error(), "lifecycle") {
		t.Fatalf("expected beginSyncActivity to be blocked by active lifecycle, got: %v", syncErr)
	}

	// Concurrent background task must also be rejected while sync lifecycle slot is held.
	if _, bgErr := mgr.StartBG("github.com/org/repo", "github.com/org/repo", "echo hi", 5*time.Second); bgErr == nil || !strings.Contains(bgErr.Error(), "lifecycle") {
		t.Fatalf("expected StartBG to be blocked by active lifecycle, got: %v", bgErr)
	}

	// Idempotent release clears both activeSync and activeLifecycle.
	release()
	release()

	syncRelease, syncErr := mgr.beginSyncActivity(repoRoot)
	if syncErr != nil {
		t.Fatalf("expected beginSyncActivity to succeed after release, got: %v", syncErr)
	}
	syncRelease()
}

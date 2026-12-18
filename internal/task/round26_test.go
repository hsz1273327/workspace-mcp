package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestValidateTeaArgs_BlocksConfigFlagEverywhere(t *testing.T) {
	pol := compileControlCLIPolicy(DefaultControlCLIPolicy())

	blocked := [][]string{
		{"--config", "/home/workspace/.config/tea/config.yml", "issues", "list"},
		{"--config=/etc/passwd", "issues", "list"},
		{"issues", "list", "--config", "/home/workspace/.config/tea/config.yml"},
		{"issues", "list", "--config=./tea.yml"},
	}
	for _, args := range blocked {
		if err := pol.validateTeaArgsInDir(args, ""); err == nil {
			t.Errorf("expected tea %v to be blocked, got nil", args)
		}
	}

	if err := pol.validateTeaArgsInDir([]string{"issues", "list"}, ""); err != nil {
		t.Errorf("expected normal tea issues list to pass, got: %v", err)
	}
}

func TestExtractCommitMessage_ParsesTrailerFlag(t *testing.T) {
	msg1 := extractCommitMessage(context.Background(), nil, "", "", nil, []string{"-m", "feat: update api", "--trailer", "Docs-Reviewed: no-change"})
	if !hasTrailerLine(msg1, "Docs-Reviewed: no-change") {
		t.Fatalf("expected --trailer space-separated form to be extracted, got %q", msg1)
	}

	msg2 := extractCommitMessage(context.Background(), nil, "", "", nil, []string{"-m", "feat: update api", "--trailer=Docs-Reviewed: no-change"})
	if !hasTrailerLine(msg2, "Docs-Reviewed: no-change") {
		t.Fatalf("expected --trailer= form to be extracted, got %q", msg2)
	}
}

func TestRunSync_BoundedWaitDelayWhenChildEscapesPGID(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     5 * time.Second,
	})
	defer mgr.Shutdown()

	// Spawn a detached session descendant (setsid) that inherits stdout and sleeps 30s.
	// Without cmd.WaitDelay, cmd.Wait() would block for the full 30s despite the parent exiting.
	start := time.Now()
	res, err := mgr.RunBash(context.Background(), "github.com/org/repo", repoRoot, "setsid sleep 5 & echo launched", 3*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunSync unexpected error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected ExitCode 0 when leader exited 0 despite WaitDelay, got %d (output=%q)", res.ExitCode, res.Output)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("RunSync hung waiting on escaped setsid child (elapsed=%v, output=%q)", elapsed, res.Output)
	}
	if !strings.Contains(res.Output, "launched") {
		t.Fatalf("expected output to contain 'launched', got %q", res.Output)
	}
}

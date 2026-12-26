package task

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type cancelAfterFirstErrContext struct {
	context.Context
	calls atomic.Int32
}

func (c *cancelAfterFirstErrContext) Err() error {
	if c.calls.Add(1) >= 2 {
		return context.Canceled
	}
	return nil
}

func TestAcquireSyncGitWriteLockFastPathChecksCanceledContext(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{DefaultSyncTimeout: 5 * time.Second})
	repoRoot := t.TempDir()

	ctx := &cancelAfterFirstErrContext{Context: context.Background()}
	release, err := m.acquireSyncGitWriteLock(ctx, repoRoot, "github.com/acme/demo", true)
	if !errors.Is(err, context.Canceled) {
		if release != nil {
			release()
		}
		t.Fatalf("expected context.Canceled from fast-path re-check, got release=%v err=%v", release != nil, err)
	}

	m.mu.Lock()
	activeCount := m.activeSyncGitWrite[repoRoot]
	m.mu.Unlock()
	if activeCount != 0 {
		t.Fatalf("expected activeSyncGitWrite to remain 0 after fast-path cancel, got %d", activeCount)
	}

	// Semaphore must have been released so a subsequent caller can acquire immediately.
	release2, err := m.acquireSyncGitWriteLock(context.Background(), repoRoot, "github.com/acme/demo", true)
	if err != nil {
		t.Fatalf("expected subsequent acquireSyncGitWriteLock to succeed after fast-path cancel, got: %v", err)
	}
	release2()
}

func TestFetchIssueBodyFailsClosedOnTruncationAndInvalidJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell shim test requires POSIX sh")
	}

	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	initCmd := exec.Command("git", "init", "-q")
	initCmd.Dir = repoDir
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	remoteCmd := exec.Command("git", "remote", "add", "origin", "https://github.com/acme/demo.git")
	remoteCmd.Dir = repoDir
	if out, err := remoteCmd.CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}

	binDir := t.TempDir()
	payloadFile := filepath.Join(t.TempDir(), "gh_payload.txt")
	shim := "#!/bin/sh\ncat \"$FAKE_GH_PAYLOAD\"\n"
	ghPath := filepath.Join(binDir, "gh")
	if err := os.WriteFile(ghPath, []byte(shim), 0o755); err != nil {
		t.Fatalf("write gh shim: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_GH_PAYLOAD", payloadFile)

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	logDir := t.TempDir()
	outProc := security.NewOutputProcessor(logDir, 256, nil)
	m := NewManager(guard, nil, outProc, Limits{DefaultSyncTimeout: 10 * time.Second})

	// 1) Truncated JSON payload must fail closed (never fall back to raw output).
	largeBody := `{"body":"## Checkpoints\n- [ ] [test] ` + strings.Repeat("A", 512) + `"}`
	if err := os.WriteFile(payloadFile, []byte(largeBody), 0o600); err != nil {
		t.Fatalf("write large payload: %v", err)
	}
	if _, err := m.fetchIssueBody(context.Background(), "github.com/acme/demo", repoDir, ForgePlatformGitHub, 42); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated error from fetchIssueBody, got: %v", err)
	}

	// Verify workflowIssueEdit also fails closed on truncated issue body instead of
	// treating oldCPs as empty and allowing checkpoint deletion.
	_, err = m.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:      "issue_edit",
		WorkDir:     repoDir,
		Project:     "github.com/acme/demo",
		IssueNumber: 42,
		Body:        "erased checkpoints",
	})
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected issue_edit to fail closed when existing body is truncated, got: %v", err)
	}

	// 2) Invalid JSON must fail closed instead of returning raw CLI output.
	if err := os.WriteFile(payloadFile, []byte("WARNING: auth\nnot-json"), 0o600); err != nil {
		t.Fatalf("write invalid json payload: %v", err)
	}
	if _, err := m.fetchIssueBody(context.Background(), "github.com/acme/demo", repoDir, ForgePlatformGitHub, 42); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatalf("expected invalid JSON error from fetchIssueBody, got: %v", err)
	}

	// 3) Valid JSON with empty body must return "" (not raw JSON).
	if err := os.WriteFile(payloadFile, []byte(`{"body":""}`), 0o600); err != nil {
		t.Fatalf("write empty body payload: %v", err)
	}
	body, err := m.fetchIssueBody(context.Background(), "github.com/acme/demo", repoDir, ForgePlatformGitHub, 42)
	if err != nil {
		t.Fatalf("expected empty body payload to succeed, got: %v", err)
	}
	if body != "" {
		t.Fatalf("expected empty string for empty issue body, got %q", body)
	}

	// 4) Valid JSON with Gitea description field must return description.
	if err := os.WriteFile(payloadFile, []byte(`{"body":"","description":"gitea body"}`), 0o600); err != nil {
		t.Fatalf("write description payload: %v", err)
	}
	body, err = m.fetchIssueBody(context.Background(), "github.com/acme/demo", repoDir, ForgePlatformGitHub, 42)
	if err != nil {
		t.Fatalf("expected description payload to succeed, got: %v", err)
	}
	if body != "gitea body" {
		t.Fatalf("expected %q, got %q", "gitea body", body)
	}
}

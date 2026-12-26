package task

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	wsruntime "github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func newR9ForgeTestManager(t *testing.T, proj string) (*Manager, string) {
	t.Helper()
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, wsruntime.NewRouter(wsruntime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	t.Cleanup(mgr.Shutdown)
	return mgr, repoDir
}

func TestR9GiteaPRListAndIssueCloseFailClosedOnUnsupportedOptions(t *testing.T) {
	proj := "gitea.example.com/org/repo"
	mgr, repoDir := newR9ForgeTestManager(t, proj)

	if _, err := mgr.workflowPRList(context.Background(), proj, repoDir, ForgePlatformGitea, ForgeWorkflowRequest{
		Base: "main",
	}); err == nil || !strings.Contains(err.Error(), "base filter is not supported on Gitea") {
		t.Fatalf("expected Gitea pr_list base filter to fail closed, got %v", err)
	}
	if _, err := mgr.workflowPRList(context.Background(), proj, repoDir, ForgePlatformGitea, ForgeWorkflowRequest{
		Head: "feature/x",
	}); err == nil || !strings.Contains(err.Error(), "head filter is not supported on Gitea") {
		t.Fatalf("expected Gitea pr_list head filter to fail closed, got %v", err)
	}

	if _, err := mgr.workflowIssueClose(context.Background(), proj, repoDir, ForgePlatformGitea, ForgeWorkflowRequest{
		IssueNumber: 12,
		Reason:      "not_planned",
	}); err == nil || !strings.Contains(err.Error(), "reason is not supported on Gitea") {
		t.Fatalf("expected Gitea issue_close reason to fail closed, got %v", err)
	}
	if _, err := mgr.workflowIssueClose(context.Background(), proj, repoDir, ForgePlatformGitea, ForgeWorkflowRequest{
		IssueNumber: 12,
		Body:        "closing comment",
	}); err == nil || !strings.Contains(err.Error(), "body comment is not supported on Gitea") {
		t.Fatalf("expected Gitea issue_close body to fail closed, got %v", err)
	}
}

func TestR9PRChecksAndAuthStatusRejectUnexpectedNonZeroExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stub test on unix")
	}
	proj := "github.com/org/repo"
	mgr, repoDir := newR9ForgeTestManager(t, proj)

	binDir := t.TempDir()
	ghStub := filepath.Join(binDir, "gh")
	script := "#!/bin/sh\necho \"stub output for exit ${R9_GH_EXIT:-0}\"\nexit \"${R9_GH_EXIT:-0}\"\n"
	if err := os.WriteFile(ghStub, []byte(script), 0o755); err != nil {
		t.Fatalf("write gh stub: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	for _, okCode := range []string{"0", "1", "8"} {
		t.Setenv("R9_GH_EXIT", okCode)
		res, err := mgr.workflowPRChecks(context.Background(), proj, repoDir, ForgePlatformGitHub, ForgeWorkflowRequest{
			PRNumber: 42,
		})
		if err != nil {
			t.Fatalf("pr_checks exit %s should succeed, got err=%v", okCode, err)
		}
		if !strings.Contains(res.CLIOutput, "exit "+okCode) {
			t.Fatalf("unexpected CLIOutput for exit %s: %q", okCode, res.CLIOutput)
		}
	}

	t.Setenv("R9_GH_EXIT", "4")
	if _, err := mgr.workflowPRChecks(context.Background(), proj, repoDir, ForgePlatformGitHub, ForgeWorkflowRequest{
		PRNumber: 42,
	}); err == nil || !strings.Contains(err.Error(), "exit 4") {
		t.Fatalf("expected pr_checks exit 4 to fail closed, got %v", err)
	}

	for _, okCode := range []string{"0", "1"} {
		t.Setenv("R9_GH_EXIT", okCode)
		res, err := mgr.workflowAuthStatus(context.Background(), proj, repoDir, ForgePlatformGitHub)
		if err != nil {
			t.Fatalf("auth_status exit %s should succeed, got err=%v", okCode, err)
		}
		if !strings.Contains(res.CLIOutput, "exit "+okCode) {
			t.Fatalf("unexpected CLIOutput for exit %s: %q", okCode, res.CLIOutput)
		}
	}

	t.Setenv("R9_GH_EXIT", "2")
	if _, err := mgr.workflowAuthStatus(context.Background(), proj, repoDir, ForgePlatformGitHub); err == nil || !strings.Contains(err.Error(), "exit 2") {
		t.Fatalf("expected auth_status exit 2 to fail closed, got %v", err)
	}
}

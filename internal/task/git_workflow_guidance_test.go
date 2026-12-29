package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initGitRepoForGuidanceTest(t *testing.T, repoDir string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	cmds := [][]string{
		{"init", "-q", "-b", "master", repoDir},
		{"-C", repoDir, "config", "user.name", "Test User"},
		{"-C", repoDir, "config", "user.email", "test@example.com"},
	}
	for _, args := range cmds {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	designDir := filepath.Join(repoDir, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir docs/design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("# v0.6.0\n"), 0o644); err != nil {
		t.Fatalf("write design doc: %v", err)
	}
	for _, args := range [][]string{
		{"-C", repoDir, "add", "docs/design/v0.6.0.md"},
		{"-C", repoDir, "commit", "-q", "-m", "chore: seed design doc"},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
}

func TestGitWorkflowGuidanceOptInAndGating(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	initGitRepoForGuidanceTest(t, repoDir)
	ctx := context.Background()

	// 1. Default disabled: branch_create and switch emit empty workflow_guidance.
	res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/off-check",
	})
	if err != nil {
		t.Fatalf("branch_create (disabled): %v", err)
	}
	if res.ExitCode != 0 || res.WorkflowGuidance != "" {
		t.Fatalf("expected empty guidance when disabled, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}

	// 2. Enable opt-in workflow_guidance.
	mgr.limits.WorkflowGuidanceEnabled = true

	// 3. branch_create on design/ surfaces docs/design/v0.6.0.md.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "design/kickoff",
	})
	if err != nil {
		t.Fatalf("branch_create (enabled): %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.WorkflowGuidance, "Design docs: v0.6.0.md.") {
		t.Fatalf("expected design doc hint on design/ branch_create, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}

	// 4. switch back to feature/off-check surfaces docs/design/v0.6.0.md.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/off-check",
	})
	if err != nil {
		t.Fatalf("switch (enabled): %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.WorkflowGuidance, "Design docs: v0.6.0.md.") {
		t.Fatalf("expected design doc hint on feature/ switch, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}

	// 5. switch to master (unmatched prefix) returns empty guidance.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "master",
	})
	if err != nil {
		t.Fatalf("switch master: %v", err)
	}
	if res.ExitCode != 0 || res.WorkflowGuidance != "" {
		t.Fatalf("expected empty guidance on master, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}

	// 6. Failed switch (non-existent branch) returns empty guidance.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/does-not-exist",
	})
	if err != nil {
		t.Fatalf("switch missing branch returned error instead of non-zero exit: %v", err)
	}
	if res.ExitCode == 0 || res.WorkflowGuidance != "" {
		t.Fatalf("expected non-zero exit and empty guidance on failed switch, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}

	// 7. Non-branch actions never emit guidance.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_list",
		Project: proj,
		WorkDir: proj,
	})
	if err != nil {
		t.Fatalf("branch_list: %v", err)
	}
	if res.WorkflowGuidance != "" {
		t.Fatalf("expected empty guidance on branch_list, got %q", res.WorkflowGuidance)
	}
}

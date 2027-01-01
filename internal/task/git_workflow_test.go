package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitWorkflowPermanentRebaseBanAndSafetyGuards(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	ctx := context.Background()

	// 1. rebase is permanently rejected.
	if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "rebase",
		Project: proj,
		WorkDir: proj,
	}); err == nil || !strings.Contains(err.Error(), "rebase") {
		t.Fatalf("expected git_workflow(action=rebase) to be permanently rejected, got: %v", err)
	}

	// 2. reset --hard is permanently rejected.
	if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:    "reset",
		Project:   proj,
		WorkDir:   proj,
		ResetMode: "hard",
	}); err == nil || !strings.Contains(err.Error(), "soft") {
		t.Fatalf("expected git_workflow(action=reset, reset_mode=hard) to be rejected, got: %v", err)
	}

	// 3. push --force is permanently rejected.
	if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "push",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/test",
		Force:   true,
	}); err == nil || !strings.Contains(err.Error(), "force") {
		t.Fatalf("expected git_workflow(action=push, force=true) to be rejected, got: %v", err)
	}

	// 4. Workspace path traversal and flag-like refs/paths are rejected.
	for _, badPath := range []string{"../escape.txt", "/etc/passwd", "-f"} {
		if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
			Action:  "add",
			Project: proj,
			WorkDir: proj,
			Paths:   []string{badPath},
		}); err == nil {
			t.Fatalf("expected bad path %q to be rejected", badPath)
		}
	}
	if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "diff",
		Project: proj,
		WorkDir: proj,
		Ref:     "--output=/tmp/leak",
	}); err == nil {
		t.Fatal("expected flag-like ref to be rejected")
	}

	// 5. Poisoned .git/config remote URL pointing to another repo blocks fetch/pull/push and forge_workflow.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	if out, err := exec.Command("git", "init", "-q", repoDir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "remote", "add", "origin", "https://github.com/other/evil.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}
	if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "fetch",
		Project: proj,
		WorkDir: proj,
	}); err == nil || !strings.Contains(err.Error(), "outside project") {
		t.Fatalf("expected spoofed origin remote to block fetch, got: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_list",
		Project: proj,
		WorkDir: proj,
	}); err == nil || !strings.Contains(err.Error(), "outside project") {
		t.Fatalf("expected spoofed origin remote to block forge_workflow, got: %v", err)
	}
}

func TestGitWorkflowEndToEndSafeOperations(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	ctx := context.Background()

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init", "-q", "-b", "main")
	runGit("config", "user.name", "Test Bot")
	runGit("config", "user.email", "bot@example.com")

	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "add",
		Project: proj,
		WorkDir: proj,
		Paths:   []string{"hello.txt"},
	}); err != nil || res.ExitCode != 0 {
		t.Fatalf("add failed: res=%+v err=%v", res, err)
	}

	if res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "commit",
		Project: proj,
		WorkDir: proj,
		Message: "init: hello",
	}); err != nil || res.ExitCode != 0 {
		t.Fatalf("commit failed: res=%+v err=%v", res, err)
	}

	if res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "rev_parse",
		Project: proj,
		WorkDir: proj,
		Ref:     "HEAD",
		Short:   true,
	}); err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Output) == "" {
		t.Fatalf("rev_parse failed: res=%+v err=%v", res, err)
	}

	if res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "log",
		Project: proj,
		WorkDir: proj,
		Limit:   5,
		Oneline: true,
	}); err != nil || res.ExitCode != 0 || !strings.Contains(res.Output, "init: hello") {
		t.Fatalf("log failed: res=%+v err=%v", res, err)
	}

	if res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/demo",
	}); err != nil || res.ExitCode != 0 {
		t.Fatalf("branch_create failed: res=%+v err=%v", res, err)
	}

	if res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "tag_create",
		Project: proj,
		WorkDir: proj,
		Tag:     "v0.1.0",
		Message: "release v0.1.0",
	}); err != nil || res.ExitCode != 0 {
		t.Fatalf("tag_create failed: res=%+v err=%v", res, err)
	}

	if res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "tag_list",
		Project: proj,
		WorkDir: proj,
	}); err != nil || res.ExitCode != 0 || !strings.Contains(res.Output, "v0.1.0") {
		t.Fatalf("tag_list failed: res=%+v err=%v", res, err)
	}
}

func TestGitWorkflowPathTraversalAndPullNoRebaseHardening(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	ctx := context.Background()

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit(repoDir, "init", "-q", "-b", "main")
	runGit(repoDir, "config", "user.name", "Test Bot")
	runGit(repoDir, "config", "user.email", "bot@example.com")

	// 1. Raw ".." segments (e.g. symlink/../target) and leading "@" paths must be rejected.
	if err := os.MkdirAll(filepath.Join(repoDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "target.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, badPath := range []string{"sub/../target.txt", "a/b/../c", "../escape.txt"} {
		if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
			Action:  "add",
			Project: proj,
			WorkDir: proj,
			Paths:   []string{badPath},
		}); err == nil {
			t.Fatalf("expected path %q to be rejected by validateGitWorkspacePaths", badPath)
		}
	}

	// 2. pull with ff_only=true must still pass --no-rebase so pull.rebase=true cannot rebase.
	args, _, _, err := buildGitWorkflowArgs("pull", repoDir, GitWorkflowRequest{
		Action: "pull",
		Branch: "main",
		FFOnly: true,
	})
	if err != nil {
		t.Fatalf("buildGitWorkflowArgs(pull, ff_only=true) failed: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--no-rebase") || !strings.Contains(joined, "--ff-only") {
		t.Fatalf("expected pull with ff_only=true to include both --no-rebase and --ff-only, got: %v", args)
	}

	// 3. Leading '+' refspec (force push bypass) must be rejected on push/fetch/pull.
	for _, action := range []string{"push", "fetch", "pull"} {
		if _, _, _, err := buildGitWorkflowArgs(action, repoDir, GitWorkflowRequest{
			Action: action,
			Branch: "+main",
		}); err == nil {
			t.Fatalf("expected %s with leading '+' branch '+main' to be rejected", action)
		}
	}
}

func TestWorkflowReadOnlyActionClassification(t *testing.T) {
	for _, ro := range []string{"status", "diff", "log", "show", "branch_list", "tag_list", "rev_parse"} {
		if !IsGitWorkflowReadOnlyAction(ro) {
			t.Errorf("expected git_workflow(%q) to be read-only", ro)
		}
	}
	for _, rw := range []string{"clone", "add", "commit", "push", "pull", "fetch", "merge", "reset", "rebase"} {
		if IsGitWorkflowReadOnlyAction(rw) {
			t.Errorf("expected git_workflow(%q) NOT to be read-only", rw)
		}
	}
	for _, ro := range []string{"list_milestones", "list_issues", "verify_gate", "pr_list", "pr_view", "pr_checks", "issue_view", "run_list", "run_view", "release_list", "release_view", "auth_status"} {
		if !IsForgeWorkflowReadOnlyAction(ro) {
			t.Errorf("expected forge_workflow(%q) to be read-only", ro)
		}
	}
	for _, rw := range []string{"create_milestone", "milestone_edit", "milestone_close", "create_issue", "check_item", "create_release", "pr_create", "pr_comment", "pr_edit", "pr_ready", "pr_merge", "issue_comment", "issue_edit", "issue_close", "issue_reopen"} {
		if IsForgeWorkflowReadOnlyAction(rw) {
			t.Errorf("expected forge_workflow(%q) NOT to be read-only", rw)
		}
	}
}

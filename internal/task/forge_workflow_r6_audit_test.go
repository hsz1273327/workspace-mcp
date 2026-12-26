package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func setupGiteaForgeTestManager(t *testing.T) (*Manager, string, string) {
	t.Helper()
	binDir := t.TempDir()
	teaLog := filepath.Join(binDir, "tea.args")
	teaScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + teaLog + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "tea"), []byte(teaScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := t.TempDir()
	giteaProj := "gitea.example.com/org/demo"
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(giteaProj)), 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{giteaProj}))
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow.PRGateEnabled = false
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		ControlCLI:         cp,
	})
	t.Cleanup(mgr.Shutdown)
	return mgr, giteaProj, teaLog
}

// TestR6GiteaPRCreateLabelsAndDraftRejection verifies that Gitea pr_create forwards
// labels via --labels and explicitly rejects unsupported draft=true or comma-containing labels.
func TestR6GiteaPRCreateLabelsAndDraftRejection(t *testing.T) {
	mgr, giteaProj, teaLog := setupGiteaForgeTestManager(t)

	// Draft PR on Gitea must fail explicitly instead of silently creating a non-draft PR.
	_, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: giteaProj,
		Title:   "feat: test",
		Body:    "Closes #1",
		Draft:   true,
	})
	if err == nil || !strings.Contains(err.Error(), "GitHub repositories only") {
		t.Fatalf("expected explicit GitHub-only error for Gitea pr_create draft, got: %v", err)
	}
	if _, statErr := os.Stat(teaLog); statErr == nil {
		t.Fatalf("tea should not have been invoked when draft=true is rejected")
	}

	// Comma inside a label on Gitea must fail explicitly.
	_, err = mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: giteaProj,
		Title:   "feat: test",
		Body:    "Closes #1",
		Labels:  []string{"bad,label"},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot contain ','") {
		t.Fatalf("expected explicit comma error for Gitea pr_create label, got: %v", err)
	}

	// Valid labels must be forwarded via --labels.
	if _, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: giteaProj,
		Title:   "feat: labeled pr",
		Body:    "Closes #1",
		Labels:  []string{"bug", "security"},
	}); err != nil {
		t.Fatalf("Gitea pr_create with labels failed: %v", err)
	}
	rawArgs, err := os.ReadFile(teaLog)
	if err != nil {
		t.Fatalf("read tea.args: %v", err)
	}
	if !strings.Contains(string(rawArgs), "--labels bug,security") {
		t.Fatalf("expected tea pulls create to pass --labels bug,security, got: %q", string(rawArgs))
	}
}

// TestR6GiteaPRMergeDeleteBranchRejection verifies that Gitea pr_merge explicitly rejects
// delete_branch=true instead of silently ignoring it.
func TestR6GiteaPRMergeDeleteBranchRejection(t *testing.T) {
	mgr, giteaProj, teaLog := setupGiteaForgeTestManager(t)

	_, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:       "pr_merge",
		WorkDir:      giteaProj,
		PRNumber:     7,
		DeleteBranch: true,
	})
	if err == nil || !strings.Contains(err.Error(), "GitHub repositories only") {
		t.Fatalf("expected explicit GitHub-only error for Gitea pr_merge delete_branch, got: %v", err)
	}
	if _, statErr := os.Stat(teaLog); statErr == nil {
		t.Fatalf("tea should not have been invoked when delete_branch=true is rejected")
	}
}

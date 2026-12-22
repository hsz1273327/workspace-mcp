package task

import (
	"context"
	"strings"
	"testing"
)

func TestValidateGitWorkspacePaths_RejectsGitMetadataSegments_R27(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{
		".git",
		".git/config",
		".GIT/HEAD",
		".git./config",
		"sub/.git/hooks/pre-commit",
	} {
		if _, err := validateGitWorkspacePaths([]string{bad}, dir); err == nil {
			t.Fatalf("expected validateGitWorkspacePaths to reject %q", bad)
		}
	}
	got, err := validateGitWorkspacePaths([]string{"README.md", "internal/task/git_workflow.go"}, dir)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected valid paths to pass, got=%v err=%v", got, err)
	}
}

func TestGiteaCreateAndListIssues_RejectCommaInLabels_R27(t *testing.T) {
	mgr, giteaProj, _ := setupGiteaForgeTestManager(t)
	if _, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:      "create_issue",
		WorkDir:     giteaProj,
		Title:       "Test issue",
		Background:  "bg",
		Scope:       "scope",
		Checkpoints: []WorkflowCheckpointInput{{Kind: "dev", Text: "do work"}},
		Labels:      []string{"bug,security"},
	}); err == nil || !strings.Contains(err.Error(), "cannot contain ',' on Gitea") {
		t.Fatalf("expected create_issue to reject comma in Gitea label, got %v", err)
	}

	if _, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "list_issues",
		WorkDir: giteaProj,
		Labels:  []string{"bug,security"},
	}); err == nil || !strings.Contains(err.Error(), "cannot contain ',' on Gitea") {
		t.Fatalf("expected list_issues to reject comma in Gitea label, got %v", err)
	}
}

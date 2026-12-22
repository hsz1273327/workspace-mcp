package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func initAuditGitRepo(t *testing.T) (string, string) {
	t.Helper()
	ws := t.TempDir()
	repo := filepath.Join(ws, "github.com", "owner", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "master")
	return ws, repo
}

func newAuditManager(t *testing.T, ws string) *Manager {
	t.Helper()
	guard, err := security.NewPathGuard(ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{})
	m.controlPolicy.gitCommitPolicy = GitCommitPolicy{
			Enabled:             true,
			PublicSurfaceGlobs:  []string{"internal/mcp/**"},
			DocGlobs:            []string{"README.md", "README.zh-CN.md"},
			DocsReviewedTrailer: "Docs-Reviewed: verified",
	}
	return m
}

func TestVerifyCheckpointEvidenceDocs_RootCommitAndMergeCommit(t *testing.T) {
	ws, repo := initAuditGitRepo(t)
	m := newAuditManager(t, ws)

	if err := os.MkdirAll(filepath.Join(repo, "internal", "mcp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "server.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("add", ".")
	run("commit", "-m", "root commit touching public surface without docs")

	_, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", "")
	if err == nil {
		t.Fatal("expected root commit docs checkpoint without docs/trailer to fail closed")
	}

	run("commit", "--amend", "-m", "root commit with trailer\n\nDocs-Reviewed: verified")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err != nil {
		t.Fatalf("expected root commit with Docs-Reviewed trailer to pass, got %v", err)
	}

	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-m", "add readme")
	run("checkout", "-b", "topic")
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "add tool")
	run("checkout", "master")
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("note\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "notes.txt")
	run("commit", "-m", "add note")
	run("merge", "--no-ff", "topic", "-m", "merge topic")

	_, _, err = m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", "")
	if err == nil {
		t.Fatal("expected merge commit docs checkpoint with public-surface changes and no docs/trailer to fail closed")
	}

	run("commit", "--amend", "-m", "merge topic\n\nDocs-Reviewed: verified")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err != nil {
		t.Fatalf("expected merge commit with Docs-Reviewed trailer to pass, got %v", err)
	}
}

func TestVerifyCheckpointEvidenceDocs_StagedDoesNotMaskUnstagedOrUntracked(t *testing.T) {
	ws, repo := initAuditGitRepo(t)
	m := newAuditManager(t, ws)

	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("add", "notes.txt")
	run("commit", "-m", "base")

	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "notes.txt")
	if err := os.MkdirAll(filepath.Join(repo, "internal", "mcp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "new_tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", "")
	if err == nil {
		t.Fatal("expected staged non-public edit not to mask untracked public-surface file")
	}

	// Verify unstaged public-surface change is not masked by staged non-public edit.
	if err := os.Remove(filepath.Join(repo, "internal", "mcp", "new_tool.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "unstaged_tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "internal/mcp/unstaged_tool.go")
	run("commit", "-m", "seed tracked public file\n\nDocs-Reviewed: verified")
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "unstaged_tool.go"), []byte("package mcp // changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("updated again\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "notes.txt")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err == nil {
		t.Fatal("expected staged non-public edit not to mask unstaged public-surface file")
	}

	// Restore tracked public file, commit a public change without docs/trailer,
	// then verify neither an untracked scratch file nor a staged non-public edit masks HEAD.
	run("checkout", "--", "internal/mcp/unstaged_tool.go")
	run("reset", "HEAD", "--", "notes.txt")
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "head_tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "internal/mcp/head_tool.go")
	run("commit", "-m", "head commit touching public surface without docs")
	if err := os.WriteFile(filepath.Join(repo, "scratch.txt"), []byte("scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err == nil {
		t.Fatal("expected untracked scratch file not to mask HEAD public-surface change")
	}
	run("add", "notes.txt")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err == nil {
		t.Fatal("expected staged non-public edit not to mask HEAD public-surface change")
	}
}

func TestBuildGitBranchWorktreeArgs_ResetPathsValidation(t *testing.T) {
	repo := t.TempDir()
	for _, badMode := range []string{"hard", "soft"} {
		_, _, err := buildGitBranchWorktreeArgs("reset", repo, GitWorkflowRequest{
			Action:    "reset",
			ResetMode: badMode,
			Paths:     []string{"README.md"},
		})
		if err == nil {
			t.Fatalf("expected reset with paths and reset_mode=%q to be rejected", badMode)
		}
	}
	args, _, err := buildGitBranchWorktreeArgs("reset", repo, GitWorkflowRequest{
		Action: "reset",
		Ref:    "HEAD~1",
		Paths:  []string{"README.md"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := strings.Join(args, " ")
	if got != "reset HEAD~1 -- README.md" {
		t.Fatalf("expected 'reset HEAD~1 -- README.md', got %q", got)
	}
}

func TestWorkflowCreateIssue_DryRunRejectsGiteaLabelComma(t *testing.T) {
	ws, repo := initAuditGitRepo(t)
	m := newAuditManager(t, ws)

	_, err := m.workflowCreateIssue(context.Background(), "git.example.com/owner/repo", repo, repo, ForgePlatformGitea, ForgeWorkflowRequest{
		Action:      "create_issue",
		Title:       "Test",
		Background:  "bg",
		Scope:       "scope",
		Checkpoints: []WorkflowCheckpointInput{{Kind: "dev", Text: "do work"}},
		Labels:      []string{"bug,urgent"},
		DryRun:      true,
	})
	if err == nil || !strings.Contains(err.Error(), "','") {
		t.Fatalf("expected dry_run on Gitea to reject comma in label, got err=%v", err)
	}
}

func TestSummaryHasErrorStopReason(t *testing.T) {
	cases := []struct {
		name    string
		summary string
		want    bool
	}{
		{
			name:    "empty summary",
			summary: "",
			want:    false,
		},
		{
			name:    "error stop reason without final output",
			summary: "Session ID: sess-1\nStop Reason: error\nError: UND_ERR_SOCKET",
			want:    true,
		},
		{
			name:    "error stop reason case-insensitive before final output",
			summary: "Session ID: sess-2\n  stop reason: Error  \n\nFinal Output:\npartial",
			want:    true,
		},
		{
			name:    "normal stop quoting error stop reason in final output",
			summary: "Session ID: sess-3\nStop Reason: stop\n\nFinal Output:\nFixed handling of Stop Reason: error.",
			want:    false,
		},
		{
			name:    "leading final output with no metadata header",
			summary: "Final Output:\nStop Reason: error",
			want:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := summaryHasErrorStopReason(tc.summary); got != tc.want {
				t.Fatalf("summaryHasErrorStopReason() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGitHasHeadStrict_Contract(t *testing.T) {
	_, repo := initAuditGitRepo(t)

	// 1. Unborn HEAD (exit code 1) -> (false, nil).
	hasHead, err := gitHasHeadStrict(context.Background(), repo, repo, os.Environ())
	if err != nil || hasHead {
		t.Fatalf("unborn repo: got (%v, %v), want (false, nil)", hasHead, err)
	}

	// 2. Repo with a commit -> (true, nil).
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")
	hasHead, err = gitHasHeadStrict(context.Background(), repo, repo, os.Environ())
	if err != nil || !hasHead {
		t.Fatalf("committed repo: got (%v, %v), want (true, nil)", hasHead, err)
	}

	// 3. Non-repository directory (exit code 128) -> (false, error).
	nonRepo := t.TempDir()
	hasHead, err = gitHasHeadStrict(context.Background(), nonRepo, nonRepo, os.Environ())
	if err == nil || hasHead {
		t.Fatalf("non-repo dir: got (%v, %v), want (false, non-nil err)", hasHead, err)
	}

	// 4. Cancelled context -> (false, error).
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	hasHead, err = gitHasHeadStrict(ctx, repo, repo, os.Environ())
	if err == nil || hasHead {
		t.Fatalf("cancelled ctx: got (%v, %v), want (false, non-nil err)", hasHead, err)
	}
}

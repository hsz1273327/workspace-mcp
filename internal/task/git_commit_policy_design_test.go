package task

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initDesignPolicyRepo(t *testing.T) (wsRoot, repoDir string) {
	t.Helper()
	wsRoot = t.TempDir()
	repoDir = filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "master")
	mustWriteRepoFile(t, repoDir, "README.md", []byte("# Repo\n"))
	mustWriteRepoFile(t, repoDir, "docs/design/retired.md", []byte("old contract\n"))
	mustWriteRepoFile(t, repoDir, "internal/app.go", []byte("package internal\n"))
	run("add", "-A")
	run("commit", "-m", "init")
	run("checkout", "-b", "design/v0.7.0-kickoff")
	return wsRoot, repoDir
}

func mustWriteRepoFile(t *testing.T, repoDir, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(repoDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func mustStageGit(t *testing.T, repoDir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = repoDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestEvaluateGitCommitPolicyDesignBranchIsolation(t *testing.T) {
	policy := GitCommitPolicy{
		Enabled:                true,
		RequireBilingualParity: boolPtr(false),
		CheckBilingualLinks:    boolPtr(false),
	}

	t.Run("blocks non-doc files on design/* branch by default", func(t *testing.T) {
		_, repoDir := initDesignPolicyRepo(t)
		mustWriteRepoFile(t, repoDir, "internal/app.go", []byte("package internal\n// edit\n"))
		mustStageGit(t, repoDir, "add", "internal/app.go")

		warnings, err := evaluateGitCommitPolicyWithWarnings(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			[]string{"commit", "-m", "bad code on design branch"}, os.Environ(), policy,
		)
		if err == nil {
			t.Fatalf("expected design/* branch to block internal/app.go, got nil (warnings=%v)", warnings)
		}
		if !strings.Contains(err.Error(), "design branch") || !strings.Contains(err.Error(), "internal/app.go") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("allows docs and markdown files on design/* branch", func(t *testing.T) {
		_, repoDir := initDesignPolicyRepo(t)
		mustWriteRepoFile(t, repoDir, "docs/design/contract.md", bytes.Repeat([]byte("a"), 25600))
		mustWriteRepoFile(t, repoDir, "README.md", []byte("# Updated\n"))
		mustStageGit(t, repoDir, "add", "-A")

		warnings, err := evaluateGitCommitPolicyWithWarnings(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			[]string{"commit", "-m", "design docs"}, os.Environ(), policy,
		)
		if err != nil {
			t.Fatalf("expected docs on design/* to pass, got err=%v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("expected 0 warnings at exact 25600 bytes, got %v", warnings)
		}
	})

	t.Run("respects per-project enforce_design_branch_only=false override", func(t *testing.T) {
		_, repoDir := initDesignPolicyRepo(t)
		mustWriteRepoFile(t, repoDir, "internal/app.go", []byte("package internal\n// ok\n"))
		mustStageGit(t, repoDir, "add", "internal/app.go")

		ovPolicy := policy
		ovPolicy.Projects = map[string]GitCommitProjectPolicy{
			"github.com/org/repo": {EnforceDesignBranchOnly: boolPtr(false)},
		}
		if _, err := evaluateGitCommitPolicyWithWarnings(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			[]string{"commit", "-m", "override"}, os.Environ(), ovPolicy,
		); err != nil {
			t.Fatalf("expected per-project override to allow commit, got err=%v", err)
		}
	})
}

func TestEvaluateGitCommitPolicyDesignDocBloatWarning(t *testing.T) {
	basePolicy := GitCommitPolicy{
		Enabled:                true,
		RequireBilingualParity: boolPtr(false),
		CheckBilingualLinks:    boolPtr(false),
	}

	t.Run("emits non-blocking warning above 25 KiB including spaces in filename", func(t *testing.T) {
		_, repoDir := initDesignPolicyRepo(t)
		mustWriteRepoFile(t, repoDir, "docs/design/my spec.md", bytes.Repeat([]byte("x"), 25601))
		mustStageGit(t, repoDir, "add", "-A")

		warnings, err := evaluateGitCommitPolicyWithWarnings(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			[]string{"commit", "-m", "large design doc"}, os.Environ(), basePolicy,
		)
		if err != nil {
			t.Fatalf("expected non-blocking warning, got err=%v", err)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "docs/design/my spec.md") || !strings.Contains(warnings[0], "25601") {
			t.Fatalf("expected bloat warning for docs/design/my spec.md, got %v", warnings)
		}
	})

	t.Run("design_doc_max_bytes=0 disables bloat warning", func(t *testing.T) {
		_, repoDir := initDesignPolicyRepo(t)
		mustWriteRepoFile(t, repoDir, "docs/design/huge.md", bytes.Repeat([]byte("x"), 40000))
		mustStageGit(t, repoDir, "add", "-A")

		zero := int64(0)
		p := basePolicy
		p.DesignDocMaxBytes = &zero
		warnings, err := evaluateGitCommitPolicyWithWarnings(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			[]string{"commit", "-m", "disabled warning"}, os.Environ(), p,
		)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("expected 0 warnings when design_doc_max_bytes=0, got %v", warnings)
		}
	})

	t.Run("deleted design doc produces no error and no warning", func(t *testing.T) {
		_, repoDir := initDesignPolicyRepo(t)
		mustStageGit(t, repoDir, "rm", "docs/design/retired.md")

		warnings, err := evaluateGitCommitPolicyWithWarnings(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			[]string{"commit", "-m", "remove retired design doc"}, os.Environ(), basePolicy,
		)
		if err != nil {
			t.Fatalf("expected pass on deleted design doc, got err=%v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("expected 0 warnings on deleted design doc, got %v", warnings)
		}
	})

	t.Run("RunGitWorkflow surfaces non-blocking bloat warnings on successful commit", func(t *testing.T) {
		mgr, proj := newTestManager(t, 4)
		defer mgr.Shutdown()
		repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
		mustStageGit(t, repoDir, "init", "-b", "master")
		mustStageGit(t, repoDir, "config", "user.name", "Test")
		mustStageGit(t, repoDir, "config", "user.email", "test@example.com")
		mustWriteRepoFile(t, repoDir, "README.md", []byte("# Repo\n"))
		mustStageGit(t, repoDir, "add", "-A")
		mustStageGit(t, repoDir, "commit", "-m", "init")
		mustStageGit(t, repoDir, "checkout", "-b", "design/v0.7.0-kickoff")
		mustWriteRepoFile(t, repoDir, "docs/design/big.md", bytes.Repeat([]byte("z"), 25601))
		mustStageGit(t, repoDir, "add", "docs/design/big.md")

		mgr.controlPolicy.gitCommitPolicy = GitCommitPolicy{
			Enabled:                true,
			RequireBilingualParity: boolPtr(false),
			CheckBilingualLinks:    boolPtr(false),
		}

		res, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
			Project: proj,
			WorkDir: proj,
			Action:  "commit",
			Message: "add oversized design contract",
		})
		if err != nil {
			t.Fatalf("RunGitWorkflow(commit) failed: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("expected exit_code=0, got %d (output=%s)", res.ExitCode, res.Output)
		}
		if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "docs/design/big.md") {
			t.Fatalf("expected RunGitWorkflow Warnings to contain bloat warning, got %v", res.Warnings)
		}
	})
}

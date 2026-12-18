package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestGitCommitPolicy_OptionalArgFlagsDoNotHideAllOrPathspec(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	docsDir := filepath.Join(repoRoot, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoRoot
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

	runGit("init", "-b", "feature/gpg-test")
	if err := os.WriteFile(filepath.Join(docsDir, "guide.md"), []byte("[English](guide.en.md)\n\n# 指南\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "guide.en.md"), []byte("[中文](guide.md)\n\n# Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Modify only docs/guide.md without updating docs/guide.en.md.
	if err := os.WriteFile(filepath.Join(docsDir, "guide.md"), []byte("[English](guide.en.md)\n\n# 指南修改\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	requireParity := true
	policy := GitCommitPolicy{
		Enabled:                true,
		RequireBilingualParity: &requireParity,
	}

	// 1. `--gpg-sign` followed by `-a` must NOT hide `-a` from commitHasAllFlag.
	if err := evaluateGitCommitPolicyStatic(
		context.Background(), repoRoot, repoRoot, "github.com/org/repo",
		[]string{"commit", "--gpg-sign", "-a", "-m", "bypass attempt"},
		os.Environ(), policy,
	); err == nil || !strings.Contains(err.Error(), "docs/guide.en.md") {
		t.Fatalf("expected --gpg-sign -a commit to be blocked by bilingual parity gate, got: %v", err)
	}

	// 2. `-S` followed by pathspec must NOT hide the pathspec from extractCommitPathspecs.
	if err := evaluateGitCommitPolicyStatic(
		context.Background(), repoRoot, repoRoot, "github.com/org/repo",
		[]string{"commit", "-S", "docs/guide.md", "-m", "bypass attempt"},
		os.Environ(), policy,
	); err == nil || !strings.Contains(err.Error(), "docs/guide.en.md") {
		t.Fatalf("expected -S <pathspec> commit to be blocked by bilingual parity gate, got: %v", err)
	}
}

func TestForgePRGate_GHBooleanFlagsDoNotHideRepoOrBodyFlags(t *testing.T) {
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
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{})
	defer mgr.Shutdown()

	pol := DefaultControlCLIPolicy()
	pol.ForgeWorkflow.PRGateEnabled = true
	mgr.controlPolicy = compileControlCLIPolicy(pol)

	// 1. `gh pr merge -m -R other/repo` must NOT treat `-m` (--merge) as consuming `-R`.
	err = mgr.evaluateForgePRGate(
		context.Background(), repoRoot, repoRoot, "github.com/org/repo",
		"gh", []string{"pr", "merge", "12", "-m", "-R", "other/repo", "--body", "Closes #1"},
		nil,
	)
	if err == nil || !strings.Contains(err.Error(), "cross-repo") {
		t.Fatalf("expected cross-repo block on `gh pr merge -m -R other/repo`, got: %v", err)
	}

	// 2. `gh pr create -d --body "Closes #42"` must NOT treat `-d` (--draft) as consuming `--body`.
	body := extractFlagValueFor("gh", "pr create", []string{"pr", "create", "-d", "--body", "Closes #42"}, "--body", "-b")
	if body != "Closes #42" {
		t.Fatalf("expected extracted body %q after -d (--draft), got %q", "Closes #42", body)
	}
}

package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func initPolicyTestRepo(t *testing.T, policy GitCommitPolicy) (*Manager, string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}
	root := t.TempDir()
	proj := "github.com/org/demo"
	repoDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(filepath.Join(repoDir, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "internal", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "internal", "private"), 0o755); err != nil {
		t.Fatal(err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "feature/policy-test")
	runGit("config", "user.name", "Tester")
	runGit("config", "user.email", "tester@example.com")

	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", "# Demo\n\n**English** | [简体中文](README.zh-CN.md)\n")
	write("README.zh-CN.md", "# Demo\n\n[English](README.md) | **简体中文**\n")
	write("docs/guide.md", "# Guide\n\n**简体中文** | [English](guide.en.md)\n")
	write("docs/guide.en.md", "# Guide\n\n[简体中文](guide.md) | **English**\n")
	write("internal/config/cfg.go", "package config\n")
	write("internal/private/logic.go", "package private\n")
	runGit("add", "-A")
	runGit("commit", "-m", "initial commit")

	guard, err := security.NewPathGuard(root, []string{proj})
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	cp := DefaultControlCLIPolicy()
	cp.GitCommitPolicy = policy
	outProc := security.NewOutputProcessor(t.TempDir(), 16384, nil)
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         2,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         cp,
	})
	return mgr, repoDir, proj
}

func TestGitCommitPolicyBilingualParityAndLinks(t *testing.T) {
	mgr, repoDir, proj := initPolicyTestRepo(t, GitCommitPolicy{
		Enabled: true,
	})
	ctx := context.Background()

	// 1. Modify only README.md without README.zh-CN.md -> BLOCKED.
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# Demo v2\n\n**English** | [简体中文](README.zh-CN.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "README.md"}, 5*time.Second); err != nil {
		t.Fatalf("git add README.md: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "docs: update english readme only"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "README.zh-CN.md") {
		t.Fatalf("expected bilingual parity block mentioning README.zh-CN.md, got: %v", err)
	}

	// 2. Stage README.zh-CN.md with a broken top link -> BLOCKED by link check.
	if err := os.WriteFile(filepath.Join(repoDir, "README.zh-CN.md"), []byte("# Demo v2\n\n[English](MISSING.md) | **简体中文**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "README.zh-CN.md"}, 5*time.Second); err != nil {
		t.Fatalf("git add README.zh-CN.md: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "docs: broken link"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "MISSING.md") {
		t.Fatalf("expected broken link block mentioning MISSING.md, got: %v", err)
	}

	// 3. Fix link in README.zh-CN.md and stage -> ALLOWED.
	if err := os.WriteFile(filepath.Join(repoDir, "README.zh-CN.md"), []byte("# Demo v2\n\n[English](README.md) | **简体中文**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "README.zh-CN.md"}, 5*time.Second); err != nil {
		t.Fatalf("git add fixed README.zh-CN.md: %v", err)
	}
	res, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "docs: update bilingual readme"}, 5*time.Second)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("expected paired bilingual commit to succeed, err=%v res=%+v", err, res)
	}
}

func TestGitCommitPolicyPublicSurfaceAndTrailer(t *testing.T) {
	mgr, repoDir, proj := initPolicyTestRepo(t, GitCommitPolicy{
		Enabled:            true,
		PublicSurfaceGlobs: []string{"internal/config/**", "Dockerfile"},
	})
	ctx := context.Background()

	// 1. Internal non-public-surface file commit without docs -> ALLOWED (no alert fatigue).
	if err := os.WriteFile(filepath.Join(repoDir, "internal", "private", "logic.go"), []byte("package private\n// internal refactor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "internal/private/logic.go"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if res, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "refactor: internal helper"}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected internal non-public commit to pass without docs, err=%v res=%+v", err, res)
	}

	// 2. Public-surface file without docs and without Docs-Reviewed trailer -> BLOCKED.
	if err := os.WriteFile(filepath.Join(repoDir, "internal", "config", "cfg.go"), []byte("package config\n// new flag\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "internal/config/cfg.go"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "feat(config): add flag"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "Docs-Reviewed: no-change") {
		t.Fatalf("expected public-surface doc-alignment block, got: %v", err)
	}

	// 3. Same staged public-surface file WITH explicit Docs-Reviewed: no-change trailer -> ALLOWED.
	msg := "feat(config): internal validation tweak\n\nDocs-Reviewed: no-change"
	if res, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", msg}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected commit with Docs-Reviewed trailer to succeed, err=%v res=%+v", err, res)
	}
}

func TestGitCommitPolicyDocBranchIsolationAndBranchPrefix(t *testing.T) {
	mgr, repoDir, proj := initPolicyTestRepo(t, GitCommitPolicy{
		Enabled:               true,
		AllowedBranchPrefixes: []string{"feature/", "fix/", "review/", "doc/"},
	})
	ctx := context.Background()

	// 1. Disallowed branch prefix -> BLOCKED.
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"checkout", "-b", "chore/bad-prefix"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "internal", "private", "logic.go"), []byte("package private\n// edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "internal/private/logic.go"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "chore: test"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "branch name must start with") {
		t.Fatalf("expected branch prefix rejection, got: %v", err)
	}

	// 2. Switch to doc/* branch with staged Go source file -> BLOCKED.
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"checkout", "-b", "doc/update-readme"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "doc: accidentally staged go file"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "non-documentation files staged") {
		t.Fatalf("expected doc/* branch source isolation block, got: %v", err)
	}

	// 3. Unstage Go file and stage paired docs -> ALLOWED on doc/* branch.
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"reset", "HEAD", "internal/private/logic.go"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "docs", "guide.md"), []byte("# Guide v2\n\n**简体中文** | [English](guide.en.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "docs", "guide.en.md"), []byte("# Guide v2\n\n[简体中文](guide.md) | **English**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "docs/guide.md", "docs/guide.en.md"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if res, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "doc: update bilingual guide"}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected pure doc commit on doc/* branch to succeed, err=%v res=%+v", err, res)
	}

	// 4. Trailing pathspec commit without `git add` or `-a` must still be checked for bilingual parity.
	if err := os.WriteFile(filepath.Join(repoDir, "docs", "guide.md"), []byte("# Guide v3\n\n**简体中文** | [English](guide.en.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "doc: single-side pathspec bypass", "docs/guide.md"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "guide.en.md") {
		t.Fatalf("expected trailing pathspec commit of docs/guide.md without sibling to be blocked, got: %v", err)
	}

	// 5. Switch to review/* branch -> ALLOWED by branch prefix whitelist and permits code hardening edits.
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"checkout", "--", "docs/guide.md"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"checkout", "-b", "review/security-hardening"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "internal/private/logic.go"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if res, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "fix(security): harden logic"}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected code hardening commit on review/* branch to succeed, err=%v res=%+v", err, res)
	}
}

func TestGitCommitPolicyRejectsPathspecFromFileAndResolvesSubdirMessageFile(t *testing.T) {
	mgr, repoDir, proj := initPolicyTestRepo(t, GitCommitPolicy{
		Enabled:             true,
		PublicSurfaceGlobs:  []string{"internal/mcp/**"},
		DocGlobs:            []string{"docs/**"},
		DocsReviewedTrailer: "Docs-Reviewed: no-change",
	})
	subDir := filepath.Join(repoDir, "internal", "mcp")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. --pathspec-from-file and --pathspec-file-nul must be blocked fail-closed.
	if err := os.WriteFile(filepath.Join(subDir, "tool.go"), []byte("package mcp\n// v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "bypass", "--pathspec-from-file=-"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "--pathspec-from-file") {
		t.Fatalf("expected --pathspec-from-file to be rejected, got: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"commit", "-m", "bypass", "--pathspec-file-nul"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "--pathspec-from-file") {
		t.Fatalf("expected --pathspec-file-nul to be rejected, got: %v", err)
	}

	// 2. -F msg.txt from subdirectory work_dir resolves relative to resolvedDir.
	if _, err := mgr.RunControlCLI(ctx, proj, proj, "git", []string{"add", "internal/mcp/tool.go"}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	msgFile := filepath.Join(subDir, "commit-msg.txt")
	if err := os.WriteFile(msgFile, []byte("fix(mcp): internal tweak\n\nDocs-Reviewed: no-change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	subWorkDir := proj + "/internal/mcp"
	res, err := mgr.RunControlCLI(ctx, proj, subWorkDir, "git", []string{"commit", "-Fcommit-msg.txt"}, 5*time.Second)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("expected -Fcommit-msg.txt relative to subdir work_dir to satisfy trailer check, err=%v res=%+v", err, res)
	}
}

package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func initReleasePolicyRepo(t *testing.T, repoDir string) {
	t.Helper()
	mustStageGit(t, repoDir, "init", "-b", "master")
	mustStageGit(t, repoDir, "config", "user.name", "Test")
	mustStageGit(t, repoDir, "config", "user.email", "test@example.com")
	mustWriteRepoFile(t, repoDir, "README.md", []byte("# Demo\n\n**English** | [简体中文](README.zh-CN.md)\n"))
	mustWriteRepoFile(t, repoDir, "README.zh-CN.md", []byte("# Demo\n\n[English](README.md) | **简体中文**\n"))
	mustWriteRepoFile(t, repoDir, "docs/arch.md", []byte("# 架构\n\n[English](arch.en.md) | **简体中文**\n"))
	mustWriteRepoFile(t, repoDir, "docs/arch.en.md", []byte("# Arch\n\n**English** | [简体中文](arch.md)\n"))
	mustStageGit(t, repoDir, "add", "-A")
	mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init clean paired docs")
}

func TestEvaluateGitReleasePolicy(t *testing.T) {
	enabledPolicy := GitCommitPolicy{Enabled: true}

	t.Run("passes on clean paired bilingual docs with no design docs", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "repo")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)

		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", os.Environ(), enabledPolicy,
		); err != nil {
			t.Fatalf("expected clean release tree to pass, got %v", err)
		}
	})

	t.Run("blocks leftover docs/design/*.md at release time but allows feature commits", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "repo")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustStageGit(t, repoDir, "checkout", "-b", "feature/in-progress")
		mustWriteRepoFile(t, repoDir, "docs/design/v0.7.0-contract.md", []byte("# Contract\n"))
		mustStageGit(t, repoDir, "add", "docs/design/v0.7.0-contract.md")

		// Normal feature branch commit must NOT be blocked by retired-design-doc release gate.
		if _, err := evaluateGitCommitPolicyWithWarnings(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			[]string{"commit", "-m", "add design doc on feature branch"}, os.Environ(), enabledPolicy,
		); err != nil {
			t.Fatalf("expected feature commit with docs/design/*.md to succeed, got %v", err)
		}
		mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "add design doc")

		// Tag/release gate MUST block HEAD while docs/design/v0.7.0-contract.md remains.
		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", os.Environ(), enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "retired design docs still present") || !strings.Contains(err.Error(), "docs/design/v0.7.0-contract.md") {
			t.Fatalf("expected retired design doc block, got %v", err)
		}

		// Per-project override can disable block_release_with_design_docs.
		overridePolicy := enabledPolicy
		overridePolicy.Projects = map[string]GitCommitProjectPolicy{
			"github.com/org/repo": {BlockReleaseWithDesignDocs: boolPtr(false)},
		}
		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", os.Environ(), overridePolicy,
		); err != nil {
			t.Fatalf("expected per-project override to allow release, got %v", err)
		}
	})

	t.Run("allows monolingual repository without false positives", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "mono")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		mustStageGit(t, repoDir, "init", "-b", "master")
		mustWriteRepoFile(t, repoDir, "README.md", []byte("# Mono Repo\n\nSee [Guide](docs/guide.md).\n"))
		mustWriteRepoFile(t, repoDir, "docs/guide.md", []byte("# Guide\n\nBack to [README](../README.md).\n"))
		mustStageGit(t, repoDir, "add", "-A")
		mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init mono")

		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/mono",
			"HEAD", "", os.Environ(), enabledPolicy,
		); err != nil {
			t.Fatalf("expected monolingual repo to pass, got %v", err)
		}
	})

	t.Run("blocks orphan localized doc without paired base", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "orphan")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustWriteRepoFile(t, repoDir, "docs/orphan.en.md", []byte("# Orphan\n"))
		mustStageGit(t, repoDir, "add", "docs/orphan.en.md")
		mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "add orphan")

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/orphan",
			"HEAD", "", os.Environ(), enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "orphan bilingual documentation") || !strings.Contains(err.Error(), "docs/orphan.en.md") {
			t.Fatalf("expected orphan bilingual doc error, got %v", err)
		}
	})

	t.Run("blocks broken top-of-file relative markdown link", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "broken-link")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustWriteRepoFile(t, repoDir, "docs/arch.md", []byte("# 架构\n\n[English](arch-missing.en.md) | **简体中文**\n"))
		mustStageGit(t, repoDir, "add", "docs/arch.md")
		mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "break switcher link")

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/broken-link",
			"HEAD", "", os.Environ(), enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "broken top-of-file relative markdown links") || !strings.Contains(err.Error(), "arch-missing.en.md") {
			t.Fatalf("expected broken link error, got %v", err)
		}
	})

	t.Run("blocks paired bilingual doc missing top-of-file language switcher", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "no-switcher")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustWriteRepoFile(t, repoDir, "README.zh-CN.md", []byte("# Demo\n\n没有语言切换链接。\n"))
		mustStageGit(t, repoDir, "add", "README.zh-CN.md")
		mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "drop switcher")

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/no-switcher",
			"HEAD", "", os.Environ(), enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "missing top-of-file language switcher") || !strings.Contains(err.Error(), "README.zh-CN.md") {
			t.Fatalf("expected missing switcher error, got %v", err)
		}
	})

	t.Run("prefers existing local tag ref when create_release omits target", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "tag-ref")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustStageGit(t, repoDir, "tag", "v0.6.0")
		// Add a design doc on HEAD after tagging v0.6.0; validating tag v0.6.0 must still pass.
		mustWriteRepoFile(t, repoDir, "docs/design/v0.7.0-next.md", []byte("# Next\n"))
		mustStageGit(t, repoDir, "add", "docs/design/v0.7.0-next.md")
		mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "next milestone design")

		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.6.0", os.Environ(), enabledPolicy,
		); err != nil {
			t.Fatalf("expected clean local tag v0.6.0 to pass even when HEAD has new design doc, got %v", err)
		}
		// Validating HEAD (or an unknown tag falling back to HEAD) must fail.
		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.7.0", os.Environ(), enabledPolicy,
		); err == nil || !strings.Contains(err.Error(), "docs/design/v0.7.0-next.md") {
			t.Fatalf("expected fallback to HEAD to catch design doc, got %v", err)
		}
	})
}

func TestManagerReleasePolicyIntegration(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	initReleasePolicyRepo(t, repoDir)

	// Add a retired design doc on HEAD.
	mustWriteRepoFile(t, repoDir, "docs/design/retired.md", []byte("# Retired\n"))
	mustStageGit(t, repoDir, "add", "docs/design/retired.md")
	mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "add retired design doc")

	mgr.controlPolicy.gitCommitPolicy = GitCommitPolicy{Enabled: true}

	// 1. RunGitWorkflow(tag_create) must be blocked by release policy.
	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Project: proj,
		WorkDir: proj,
		Action:  "tag_create",
		Tag:     "v0.6.0",
		Message: "Release v0.6.0",
	}); err == nil || !strings.Contains(err.Error(), "docs/design/retired.md") {
		t.Fatalf("expected tag_create to be blocked by retired design doc, got %v", err)
	}

	// 2. RunForgeWorkflow(create_release, dry_run=true) must also be blocked early.
	releaseReq := ForgeWorkflowRequest{
		Project: proj,
		WorkDir: proj,
		Action:  "create_release",
		Tag:     "v0.6.0",
		Title:   "v0.6.0 Release",
		DryRun:  true,
		ZH: &ReleaseNotesLang{
			NewFeatures: []string{"新增控制面发版护栏"},
		},
		EN: &ReleaseNotesLang{
			NewFeatures: []string{"Added control-plane release guardrail"},
		},
	}
	if _, err := mgr.RunForgeWorkflow(context.Background(), releaseReq); err == nil || !strings.Contains(err.Error(), "docs/design/retired.md") {
		t.Fatalf("expected create_release dry_run to be blocked by retired design doc, got %v", err)
	}

	// 3. Remove retired design doc -> both tag_create and create_release dry_run pass.
	mustStageGit(t, repoDir, "rm", "docs/design/retired.md")
	mustStageGit(t, repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "remove retired design doc")

	tagRes, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Project: proj,
		WorkDir: proj,
		Action:  "tag_create",
		Tag:     "v0.6.0",
		Message: "Release v0.6.0",
	})
	if err != nil || tagRes.ExitCode != 0 {
		t.Fatalf("expected tag_create to succeed after cleanup, got res=%+v err=%v", tagRes, err)
	}

	relRes, err := mgr.RunForgeWorkflow(context.Background(), releaseReq)
	if err != nil || !relRes.DryRun || relRes.RenderedBody == "" {
		t.Fatalf("expected create_release dry_run to succeed after cleanup, got res=%+v err=%v", relRes, err)
	}
}

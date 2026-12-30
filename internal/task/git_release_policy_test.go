package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func sanitizedTestEnv() []string {
	return security.SetEnvPairs(security.StripAmbientGitRepoEnv(os.Environ()), security.SafeGitEnvPairs())
}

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
	mustStageGit(t, repoDir, "commit", "-m", "init clean paired docs")
}

func TestEvaluateGitReleasePolicy(t *testing.T) {
	enabledPolicy := GitCommitPolicy{Enabled: true}
	env := sanitizedTestEnv()

	t.Run("passes on clean paired bilingual docs with no design docs", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "repo")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)

		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", env, enabledPolicy,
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
			[]string{"commit", "-m", "add design doc on feature branch"}, env, enabledPolicy,
		); err != nil {
			t.Fatalf("expected feature commit with docs/design/*.md to succeed, got %v", err)
		}
		mustStageGit(t, repoDir, "commit", "-m", "add design doc")

		// Tag/release gate MUST block HEAD while docs/design/v0.7.0-contract.md remains.
		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", env, enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "retired design docs still present") || !strings.Contains(err.Error(), "docs/design/v0.7.0-contract.md") {
			t.Fatalf("expected retired design doc block, got %v", err)
		}

		// Per-project override disables design-doc block but MUST still enforce bilingual checks.
		mustWriteRepoFile(t, repoDir, "docs/orphan.en.md", []byte("# Orphan\n"))
		mustStageGit(t, repoDir, "add", "docs/orphan.en.md")
		mustStageGit(t, repoDir, "commit", "-m", "add orphan doc")

		overridePolicy := enabledPolicy
		overridePolicy.Projects = map[string]GitCommitProjectPolicy{
			"github.com/org/repo": {BlockReleaseWithDesignDocs: boolPtr(false)},
		}
		err = evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", env, overridePolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "orphan bilingual documentation") {
			t.Fatalf("expected bilingual checks to remain active when block_release_with_design_docs=false, got %v", err)
		}
	})

	t.Run("matches docs/design case-insensitively", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "case-design")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustWriteRepoFile(t, repoDir, "Docs/Design/Contract.MD", []byte("# Contract\n"))
		mustStageGit(t, repoDir, "add", "Docs/Design/Contract.MD")
		mustStageGit(t, repoDir, "commit", "-m", "add mixed-case design doc")

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/case-design",
			"HEAD", "", env, enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "Docs/Design/Contract.MD") {
			t.Fatalf("expected mixed-case Docs/Design/Contract.MD to be blocked, got %v", err)
		}
	})

	t.Run("allows monolingual repository without false positives", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "mono")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		mustStageGit(t, repoDir, "init", "-b", "master")
		mustStageGit(t, repoDir, "config", "user.name", "Test")
		mustStageGit(t, repoDir, "config", "user.email", "test@example.com")
		mustWriteRepoFile(t, repoDir, "README.md", []byte("# Mono Repo\n\nSee [Guide](docs/guide.md).\n"))
		mustWriteRepoFile(t, repoDir, "docs/guide.md", []byte("# Guide\n\nBack to [README](../README.md).\n"))
		mustStageGit(t, repoDir, "add", "-A")
		mustStageGit(t, repoDir, "commit", "-m", "init mono")

		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/mono",
			"HEAD", "", env, enabledPolicy,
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
		mustStageGit(t, repoDir, "commit", "-m", "add orphan")

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/orphan",
			"HEAD", "", env, enabledPolicy,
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
		mustStageGit(t, repoDir, "commit", "-m", "break switcher link")

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/broken-link",
			"HEAD", "", env, enabledPolicy,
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
		mustStageGit(t, repoDir, "commit", "-m", "drop switcher")

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/no-switcher",
			"HEAD", "", env, enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "missing top-of-file language switcher") || !strings.Contains(err.Error(), "README.zh-CN.md") {
			t.Fatalf("expected missing switcher error, got %v", err)
		}
	})

	t.Run("fails closed when create_release omits target and local tag is missing", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "tag-ref")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustStageGit(t, repoDir, "tag", "v0.6.0")
		// Add a design doc on HEAD after tagging v0.6.0; validating existing local tag v0.6.0 passes.
		mustWriteRepoFile(t, repoDir, "docs/design/v0.7.0-next.md", []byte("# Next\n"))
		mustStageGit(t, repoDir, "add", "docs/design/v0.7.0-next.md")
		mustStageGit(t, repoDir, "commit", "-m", "next milestone design")

		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.6.0", env, enabledPolicy,
		); err != nil {
			t.Fatalf("expected clean local tag v0.6.0 to pass even when HEAD has new design doc, got %v", err)
		}
		// Unknown local tag without explicit target MUST fail closed instead of silently checking HEAD.
		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.7.0", env, enabledPolicy,
		); err == nil || !strings.Contains(err.Error(), "local tag \"refs/tags/v0.7.0\" could not be resolved") {
			t.Fatalf("expected fail-closed error for missing local tag, got %v", err)
		}
		// Explicit target ref validates that target commit directly.
		if err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"master", "v0.7.0", env, enabledPolicy,
		); err == nil || !strings.Contains(err.Error(), "docs/design/v0.7.0-next.md") {
			t.Fatalf("expected explicit target master to catch design doc, got %v", err)
		}
	})

	t.Run("rejects subtree revspecs and metacharacter targets fail-closed", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "revspec")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustWriteRepoFile(t, repoDir, "docs/design/retired.md", []byte("# Retired\n"))
		mustStageGit(t, repoDir, "add", "docs/design/retired.md")
		mustStageGit(t, repoDir, "commit", "-m", "add retired design doc")

		for _, badRef := range []string{"HEAD:docs", "HEAD~1", "HEAD^", "master..HEAD", "HEAD@{0}", "-bad"} {
			err := evaluateGitReleasePolicyWithEnv(
				context.Background(), repoDir, repoDir, "github.com/org/revspec",
				badRef, "", env, enabledPolicy,
			)
			if err == nil || !strings.Contains(err.Error(), "invalid target ref") {
				t.Fatalf("expected invalid target ref error for %q, got %v", badRef, err)
			}
		}
	})

	t.Run("blocks nested git repository work_dir bypass", func(t *testing.T) {
		outerRepo := filepath.Join(t.TempDir(), "github.com", "org", "outer")
		nestedRepo := filepath.Join(outerRepo, "nested")
		if err := os.MkdirAll(nestedRepo, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, outerRepo)
		initReleasePolicyRepo(t, nestedRepo)

		err := evaluateGitReleasePolicyWithEnv(
			context.Background(), outerRepo, nestedRepo, "github.com/org/outer",
			"HEAD", "", env, enabledPolicy,
		)
		if err == nil || !strings.Contains(err.Error(), "git release policy gate:") {
			t.Fatalf("expected nested repo work_dir bypass to be blocked, got %v", err)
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
	mustStageGit(t, repoDir, "commit", "-m", "add retired design doc")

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

	// 2. RunForgeWorkflow(create_release, dry_run=true) with explicit target must be blocked early.
	releaseReq := ForgeWorkflowRequest{
		Project: proj,
		WorkDir: proj,
		Action:  "create_release",
		Tag:     "v0.6.0",
		Target:  "master",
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

	// 3. Remove retired design doc -> both tag_create and create_release dry_run (even without target once tag exists) pass.
	mustStageGit(t, repoDir, "rm", "docs/design/retired.md")
	mustStageGit(t, repoDir, "commit", "-m", "remove retired design doc")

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

	releaseReq.Target = ""
	relRes, err := mgr.RunForgeWorkflow(context.Background(), releaseReq)
	if err != nil || !relRes.DryRun || relRes.RenderedBody == "" {
		t.Fatalf("expected create_release dry_run to succeed after cleanup and local tag creation, got res=%+v err=%v", relRes, err)
	}
}

package task

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func assertReleaseErrCode(t *testing.T, err error, want errcode.Code) {
	t.Helper()
	if code, ok := errcode.CodeOf(err); !ok || code != want {
		t.Fatalf("errcode.CodeOf(%v) = (%q, %v), want (%q, true)", err, code, ok, want)
	}
}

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

		oid, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", env, enabledPolicy, nil,
		)
		if err != nil || !oid.PolicyEnabled() || oid.CommitOID() == "" || oid.RemoteVerified() {
			t.Fatalf("expected clean release tree to pass with commit OID, got target=%+v err=%v", oid, err)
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
		_, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", env, enabledPolicy, nil,
		)
		if err == nil || !strings.Contains(err.Error(), "retired design docs still present") || !strings.Contains(err.Error(), "docs/design/v0.7.0-contract.md") {
			t.Fatalf("expected retired design doc block, got %v", err)
		}
		assertReleaseErrCode(t, err, errcode.PolicyBlocked)

		// Per-project override disables design-doc block but MUST still enforce bilingual checks.
		mustWriteRepoFile(t, repoDir, "docs/orphan.en.md", []byte("# Orphan\n"))
		mustStageGit(t, repoDir, "add", "docs/orphan.en.md")
		mustStageGit(t, repoDir, "commit", "-m", "add orphan doc")

		overridePolicy := enabledPolicy
		overridePolicy.Projects = map[string]GitCommitProjectPolicy{
			"github.com/org/repo": {BlockReleaseWithDesignDocs: boolPtr(false)},
		}
		_, err = evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/repo",
			"HEAD", "", env, overridePolicy, nil,
		)
		if err == nil || !strings.Contains(err.Error(), "orphan bilingual documentation") {
			t.Fatalf("expected bilingual checks to remain active when block_release_with_design_docs=false, got %v", err)
		}
		assertReleaseErrCode(t, err, errcode.PolicyBlocked)
	})

	t.Run("matches docs/design and bilingual docs case-insensitively", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "case-design")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustWriteRepoFile(t, repoDir, "Docs/Design/Contract.MD", []byte("# Contract\n"))
		mustStageGit(t, repoDir, "add", "Docs/Design/Contract.MD")
		mustStageGit(t, repoDir, "commit", "-m", "add mixed-case design doc")

		_, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/case-design",
			"HEAD", "", env, enabledPolicy, nil,
		)
		if err == nil || !strings.Contains(err.Error(), "Docs/Design/Contract.MD") {
			t.Fatalf("expected mixed-case Docs/Design/Contract.MD to be blocked, got %v", err)
		}

		// Remove design doc and add mixed-case orphan bilingual doc.
		mustStageGit(t, repoDir, "rm", "Docs/Design/Contract.MD")
		mustWriteRepoFile(t, repoDir, "Docs/Guide.ZH-CN.MD", []byte("# Guide\n"))
		mustStageGit(t, repoDir, "add", "Docs/Guide.ZH-CN.MD")
		mustStageGit(t, repoDir, "commit", "-m", "add mixed-case orphan bilingual doc")

		_, err = evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/case-design",
			"HEAD", "", env, enabledPolicy, nil,
		)
		if err == nil || !strings.Contains(err.Error(), "orphan bilingual documentation") || !strings.Contains(err.Error(), "Docs/Guide.ZH-CN.MD") {
			t.Fatalf("expected mixed-case Docs/Guide.ZH-CN.MD orphan to be blocked, got %v", err)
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

		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/mono",
			"HEAD", "", env, enabledPolicy, nil,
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

		_, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/orphan",
			"HEAD", "", env, enabledPolicy, nil,
		)
		if err == nil || !strings.Contains(err.Error(), "orphan bilingual documentation") || !strings.Contains(err.Error(), "docs/orphan.en.md") {
			t.Fatalf("expected orphan bilingual doc error, got %v", err)
		}
		assertReleaseErrCode(t, err, errcode.PolicyBlocked)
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

		_, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/broken-link",
			"HEAD", "", env, enabledPolicy, nil,
		)
		if err == nil || !strings.Contains(err.Error(), "broken top-of-file relative markdown links") || !strings.Contains(err.Error(), "arch-missing.en.md") {
			t.Fatalf("expected broken link error, got %v", err)
		}
		assertReleaseErrCode(t, err, errcode.PolicyBlocked)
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

		_, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/no-switcher",
			"HEAD", "", env, enabledPolicy, nil,
		)
		if err == nil || !strings.Contains(err.Error(), "missing top-of-file language switcher") || !strings.Contains(err.Error(), "README.zh-CN.md") {
			t.Fatalf("expected missing switcher error, got %v", err)
		}
		assertReleaseErrCode(t, err, errcode.PolicyBlocked)
	})

	t.Run("fails closed on missing local tag, tag-vs-target conflict, and remote divergence", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "tag-ref")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)
		mustStageGit(t, repoDir, "tag", "v0.6.0")
		cleanOID, ok, err := resolveLocalCommitOIDStrict(context.Background(), repoDir, repoDir, env, "v0.6.0")
		if err != nil || !ok {
			t.Fatalf("resolve v0.6.0: ok=%v err=%v", ok, err)
		}

		// Add a design doc on HEAD after tagging v0.6.0.
		mustWriteRepoFile(t, repoDir, "docs/design/v0.7.0-next.md", []byte("# Next\n"))
		mustStageGit(t, repoDir, "add", "docs/design/v0.7.0-next.md")
		mustStageGit(t, repoDir, "commit", "-m", "next milestone design")

		// Local-only repo (no origin): tag_create (tag == "") on clean commit passes.
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			cleanOID, "", env, enabledPolicy, nil,
		); err != nil {
			t.Fatalf("expected local tag_create on clean commit without origin to pass, got %v", err)
		}

		// Local-only repo (no origin): create_release (tag != "") MUST fail closed.
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.6.0", env, enabledPolicy, nil,
		); err == nil || !strings.Contains(err.Error(), "origin remote is not configured") {
			t.Fatalf("expected fail-closed missing origin error for create_release, got %v", err)
		} else {
			assertReleaseErrCode(t, err, errcode.PolicyBlocked)
		}

		// Unknown local tag without explicit target MUST fail closed.
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.7.0", env, enabledPolicy, nil,
		); err == nil || !strings.Contains(err.Error(), "local tag \"refs/tags/v0.7.0\" could not be resolved") {
			t.Fatalf("expected fail-closed error for missing local tag, got %v", err)
		} else {
			assertReleaseErrCode(t, err, errcode.PolicyBlocked)
		}

		// Existing local tag v0.6.0 conflicting with explicit target master MUST fail closed.
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"master", "v0.6.0", env, enabledPolicy, nil,
		); err == nil || !strings.Contains(err.Error(), "conflicts with target") {
			t.Fatalf("expected tag-vs-target conflict error, got %v", err)
		} else {
			assertReleaseErrCode(t, err, errcode.PolicyBlocked)
		}

		// Configure origin remote to exercise remote alignment checks.
		mustStageGit(t, repoDir, "remote", "add", "origin", "https://github.com/org/tag-ref.git")

		// 1. Remote tag diverges from local tag -> blocked.
		divergedRemote := func(_ context.Context, _ ...string) (map[string]string, error) {
			return map[string]string{"refs/tags/v0.6.0": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}, nil
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.6.0", env, enabledPolicy, divergedRemote,
		); err == nil || !strings.Contains(err.Error(), "differs from local validated commit") {
			t.Fatalf("expected remote tag divergence error, got %v", err)
		} else {
			assertReleaseErrCode(t, err, errcode.PolicyBlocked)
		}

		// 2. Tag not pushed to origin and no target specified -> blocked.
		unpushedRemote := func(_ context.Context, _ ...string) (map[string]string, error) {
			return map[string]string{}, nil
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.6.0", env, enabledPolicy, unpushedRemote,
		); err == nil || !strings.Contains(err.Error(), "not pushed to origin") {
			t.Fatalf("expected unpushed tag error, got %v", err)
		} else {
			assertReleaseErrCode(t, err, errcode.PolicyBlocked)
		}

		// 3. Remote tag matches local validated commit (peeled annotated tag) -> passes.
		syncedRemote := func(_ context.Context, _ ...string) (map[string]string, error) {
			return map[string]string{
				"refs/tags/v0.6.0":    "1111111111111111111111111111111111111111",
				"refs/tags/v0.6.0^{}": cleanOID,
			}, nil
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"", "v0.6.0", env, enabledPolicy, syncedRemote,
		); err != nil {
			t.Fatalf("expected synced peeled remote tag to pass, got %v", err)
		}

		// 4. Explicit target branch with new tag: aligned remote branch passes and pins OID.
		headOID, ok, err := resolveLocalCommitOIDStrict(context.Background(), repoDir, repoDir, env, "master")
		if err != nil || !ok {
			t.Fatalf("resolve master: ok=%v err=%v", ok, err)
		}
		disabledDocs := false
		docsDisabledPolicy := GitCommitPolicy{
			Enabled: true,
			Projects: map[string]GitCommitProjectPolicy{
				"github.com/org/tag-ref": {
					BlockReleaseWithDesignDocs: &disabledDocs,
					RequireBilingualParity:     &disabledDocs,
					CheckBilingualLinks:        &disabledDocs,
				},
			},
		}
		alignedBranchRemote := func(_ context.Context, _ ...string) (map[string]string, error) {
			return map[string]string{"refs/heads/master": headOID}, nil
		}
		pinnedOID, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"master", "v0.7.0", env, docsDisabledPolicy, alignedBranchRemote,
		)
		if err != nil || !pinnedOID.PolicyEnabled() || !pinnedOID.RemoteVerified() || pinnedOID.CommitOID() != headOID {
			t.Fatalf("expected aligned explicit target branch to pass and pin OID %s, got target=%+v err=%v", headOID, pinnedOID, err)
		}

		// 5. Explicit target branch with new tag: diverged remote branch blocks release.
		divergedBranchRemote := func(_ context.Context, _ ...string) (map[string]string, error) {
			return map[string]string{"refs/heads/master": cleanOID}, nil
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"master", "v0.7.0", env, docsDisabledPolicy, divergedBranchRemote,
		); err == nil || !strings.Contains(err.Error(), "remote target ref \"refs/heads/master\" on origin") {
			t.Fatalf("expected remote branch divergence error, got %v", err)
		}

		// 5b. Explicit target branch absent on origin -> fail closed (must not fail open).
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"master", "v0.7.0", env, docsDisabledPolicy, unpushedRemote,
		); err == nil || !strings.Contains(err.Error(), "remote target ref \"refs/heads/master\" does not exist on origin") {
			t.Fatalf("expected missing remote branch error, got %v", err)
		}

		// 5c. Fully-qualified branch target (refs/heads/master) aligned -> passes.
		if oid, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"refs/heads/master", "v0.7.0", env, docsDisabledPolicy, alignedBranchRemote,
		); err != nil || !oid.RemoteVerified() || oid.CommitOID() != headOID {
			t.Fatalf("expected fully-qualified target refs/heads/master to pass, got target=%+v err=%v", oid, err)
		}

		// 5d. Commit SHA target: passes when published on origin, fails closed when absent.
		var queriedCommitRefs []string
		commitMatchRemote := func(_ context.Context, refs ...string) (map[string]string, error) {
			queriedCommitRefs = append([]string{}, refs...)
			return map[string]string{"refs/heads/master": headOID}, nil
		}
		if oid, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			headOID, "v0.7.0", env, docsDisabledPolicy, commitMatchRemote,
		); err != nil || !oid.RemoteVerified() || oid.CommitOID() != headOID {
			t.Fatalf("expected published commit SHA target to pass, got target=%+v err=%v", oid, err)
		}
		if !strings.Contains(strings.Join(queriedCommitRefs, ","), "refs/heads/*") {
			t.Fatalf("expected commit SHA target to query remote branch/tag namespaces, got %v", queriedCommitRefs)
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			headOID, "v0.7.0", env, docsDisabledPolicy, unpushedRemote,
		); err == nil || !strings.Contains(err.Error(), "does not match any branch or tag on origin") {
			t.Fatalf("expected unpushed commit SHA target to fail closed, got %v", err)
		}

		// 5e. Local tag target (v0.6.0) used as explicit target for a new release tag v0.6.1:
		// passes when refs/tags/v0.6.0 matches on origin, fails closed when absent.
		var queriedTagTargetRefs []string
		syncedTagTargetRemote := func(_ context.Context, refs ...string) (map[string]string, error) {
			queriedTagTargetRefs = append([]string{}, refs...)
			return map[string]string{"refs/tags/v0.6.0": cleanOID}, nil
		}
		if oid, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"v0.6.0", "v0.6.1", env, enabledPolicy, syncedTagTargetRemote,
		); err != nil || !oid.RemoteVerified() || oid.CommitOID() != cleanOID {
			t.Fatalf("expected aligned tag target v0.6.0 to pass, got target=%+v err=%v", oid, err)
		}
		if !strings.Contains(strings.Join(queriedTagTargetRefs, ","), "refs/tags/v0.6.0^{}") {
			t.Fatalf("expected tag target to query refs/tags/v0.6.0^{}, got %v", queriedTagTargetRefs)
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"v0.6.0", "v0.6.1", env, enabledPolicy, unpushedRemote,
		); err == nil || !strings.Contains(err.Error(), "remote target ref \"refs/tags/v0.6.0\" does not exist on origin") {
			t.Fatalf("expected missing remote tag target to fail closed, got %v", err)
		}

		// 5f. Matching remote release tag + absent explicit target branch -> fail closed.
		mustStageGit(t, repoDir, "branch", "release-v0.6.0", cleanOID)
		tagOnlyRemote := func(_ context.Context, _ ...string) (map[string]string, error) {
			return map[string]string{"refs/tags/v0.6.0": cleanOID}, nil
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"release-v0.6.0", "v0.6.0", env, enabledPolicy, tagOnlyRemote,
		); err == nil || !strings.Contains(err.Error(), "remote target ref \"refs/heads/release-v0.6.0\" does not exist on origin") {
			t.Fatalf("expected absent explicit target branch to fail closed even when remote tag matches, got %v", err)
		}

		// 5g. Detached HEAD target: rev-parse --symbolic-full-name HEAD yields "HEAD",
		// so it uses the commit-target scan (passes when published, fails closed when absent).
		mustStageGit(t, repoDir, "checkout", "--detach", cleanOID)
		detachedMatchRemote := func(_ context.Context, refs ...string) (map[string]string, error) {
			if !strings.Contains(strings.Join(refs, ","), "refs/heads/*") {
				t.Fatalf("expected commit scan refs for detached HEAD, got %v", refs)
			}
			return map[string]string{"refs/tags/v0.6.0": cleanOID}, nil
		}
		if oid, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"HEAD", "v0.6.1", env, enabledPolicy, detachedMatchRemote,
		); err != nil || !oid.RemoteVerified() || oid.CommitOID() != cleanOID {
			t.Fatalf("expected detached HEAD target matching published remote commit to pass, got target=%+v err=%v", oid, err)
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"HEAD", "v0.6.1", env, enabledPolicy, unpushedRemote,
		); err == nil || !strings.Contains(err.Error(), "does not match any branch or tag on origin") {
			t.Fatalf("expected detached HEAD target absent on origin to fail closed, got %v", err)
		}
		mustStageGit(t, repoDir, "checkout", "master")

		// 5h. Git replacement ref (refs/replace/<dirtyOID> -> <cleanOID>) must NOT bypass
		// release policy inspection; --no-replace-objects / GIT_NO_REPLACE_OBJECTS=1 ensures
		// the real dirty commit tree is still inspected and blocked.
		mustStageGit(t, repoDir, "replace", headOID, cleanOID)
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"master", "v0.7.0", env, enabledPolicy, alignedBranchRemote,
		); err == nil || !strings.Contains(err.Error(), "docs/design/v0.7.0-next.md") {
			t.Fatalf("expected git replace ref not to bypass retired-design-doc gate, got %v", err)
		}
		mustStageGit(t, repoDir, "replace", "-d", headOID)

		// 5i. Verify gitCLocaleEnv strips spoofed GIT_NO_REPLACE_OBJECTS and sets =1.
		normEnv := gitCLocaleEnv([]string{"FOO=bar", "GIT_NO_REPLACE_OBJECTS=0", "LC_ALL=ja_JP.UTF-8"})
		foundNoReplace := false
		for _, kv := range normEnv {
			if kv == "GIT_NO_REPLACE_OBJECTS=0" {
				t.Fatalf("expected gitCLocaleEnv to strip GIT_NO_REPLACE_OBJECTS=0, got %v", normEnv)
			}
			if kv == "GIT_NO_REPLACE_OBJECTS=1" {
				foundNoReplace = true
			}
		}
		if !foundNoReplace {
			t.Fatalf("expected gitCLocaleEnv to set GIT_NO_REPLACE_OBJECTS=1, got %v", normEnv)
		}

		// 5j. Commit-policy staged-file scan must ignore refs/replace/* on HEAD.
		mustWriteRepoFile(t, repoDir, "README.de.md", []byte("# Orphan\n"))
		mustStageGit(t, repoDir, "add", "README.de.md")
		mustStageGit(t, repoDir, "commit", "-m", "commit matching future index")
		orphanOID, ok, err := resolveLocalCommitOIDStrict(context.Background(), repoDir, repoDir, env, "HEAD")
		if err != nil || !ok {
			t.Fatalf("resolve orphanOID: ok=%v err=%v", ok, err)
		}
		mustStageGit(t, repoDir, "reset", "--soft", headOID)
		mustStageGit(t, repoDir, "replace", headOID, orphanOID)
		stagedFiles, err := gitNameOnlyListInDir(context.Background(), repoDir, repoDir, repoDir, env, []string{"diff", "--cached", "--name-only", "-z"})
		if err != nil || !strings.Contains(strings.Join(stagedFiles, ","), "README.de.md") {
			t.Fatalf("expected gitNameOnlyListInDir to still detect staged README.de.md despite HEAD replace ref, got files=%v err=%v", stagedFiles, err)
		}
		mustStageGit(t, repoDir, "replace", "-d", headOID)
		mustStageGit(t, repoDir, "reset", "--hard", headOID)

		// 5k. Verify --no-replace-objects CLI flag blocks refs/replace/* independently
		// when GIT_NO_REPLACE_OBJECTS is omitted from the subprocess env.
		mustStageGit(t, repoDir, "replace", headOID, cleanOID)
		envNoReplaceFlagOnly := make([]string, 0, len(env))
		for _, kv := range env {
			if strings.HasPrefix(kv, "GIT_NO_REPLACE_OBJECTS=") {
				continue
			}
			envNoReplaceFlagOnly = append(envNoReplaceFlagOnly, kv)
		}
		args := append(security.SafeGitArgs(true), "ls-tree", "-r", "--name-only", headOID)
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = envNoReplaceFlagOnly
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git SafeGitArgs ls-tree failed: %v (%s)", err, string(out))
		}
		if !strings.Contains(string(out), "docs/design/v0.7.0-next.md") {
			t.Fatalf("expected SafeGitArgs --no-replace-objects flag to expose real tree without GIT_NO_REPLACE_OBJECTS env, got %s", string(out))
		}
		mustStageGit(t, repoDir, "replace", "-d", headOID)

		// 6. Origin configured but remote ref verifier nil -> fail closed.
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/tag-ref",
			"master", "v0.7.0", env, docsDisabledPolicy, nil,
		); err == nil || !strings.Contains(err.Error(), "remote ref verifier unavailable for origin") {
			t.Fatalf("expected missing remote verifier error, got %v", err)
		}
	})

	t.Run("commit-policy bilingual parity matches mixed-case siblings case-insensitively", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "mixed-case-parity")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)

		mustWriteRepoFile(t, repoDir, "docs/Guide.MD", []byte("[中文](Guide.ZH-CN.MD)\n# Guide\n"))
		mustWriteRepoFile(t, repoDir, "docs/Guide.ZH-CN.MD", []byte("[English](Guide.MD)\n# 指南\n"))
		mustStageGit(t, repoDir, "add", "docs/Guide.MD", "docs/Guide.ZH-CN.MD")
		mustStageGit(t, repoDir, "commit", "-m", "add mixed-case bilingual docs")

		// Update only one side on disk and in index.
		mustWriteRepoFile(t, repoDir, "docs/Guide.MD", []byte("[中文](Guide.ZH-CN.MD)\n# Guide v2\n"))
		mustStageGit(t, repoDir, "add", "docs/Guide.MD")

		if err := checkBilingualDocsOnFiles(repoDir, []string{"docs/Guide.MD"}, enabledPolicy, "github.com/org/mixed-case-parity"); err == nil || !strings.Contains(err.Error(), "docs/Guide.ZH-CN.MD") {
			t.Fatalf("expected checkBilingualDocsOnFiles to detect mixed-case sibling docs/Guide.ZH-CN.MD, got %v", err)
		}
		if err := checkBilingualDocsOnRef(context.Background(), repoDir, repoDir, nil, "HEAD", []string{"docs/Guide.MD"}, enabledPolicy, "github.com/org/mixed-case-parity"); err == nil || !strings.Contains(err.Error(), "docs/Guide.ZH-CN.MD") {
			t.Fatalf("expected checkBilingualDocsOnRef(HEAD) to detect mixed-case sibling docs/Guide.ZH-CN.MD, got %v", err)
		}
		// Updating both mixed-case siblings together must pass parity.
		if err := checkBilingualDocsOnFiles(repoDir, []string{"docs/Guide.MD", "docs/Guide.ZH-CN.MD"}, enabledPolicy, "github.com/org/mixed-case-parity"); err != nil {
			t.Fatalf("expected paired mixed-case update to pass checkBilingualDocsOnFiles, got %v", err)
		}
		// Index-backed commit-policy source (refPrefix == "") must also block single-sided edit.
		src := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir}
		eff := resolveEffectiveGitCommitPolicy(enabledPolicy, "github.com/org/mixed-case-parity")
		if err := checkBilingualDocsWithSource(src, []string{"docs/Guide.MD"}, map[string]struct{}{"docs/Guide.MD": {}}, eff); err == nil || !strings.Contains(err.Error(), "docs/Guide.ZH-CN.MD") {
			t.Fatalf("expected index gitIndexDocSource parity check to detect mixed-case sibling docs/Guide.ZH-CN.MD, got %v", err)
		}
		// Direct rootDocSource check: returns canonical on-disk casing and caches directory entries.
		root, err := security.OpenSafeRoot(repoDir)
		if err != nil {
			t.Fatalf("OpenSafeRoot: %v", err)
		}
		defer func() { _ = root.Close() }()
		rsrc := &rootDocSource{root: root}
		gotPaths, err := rsrc.FindSiblingsCaseInsensitive("docs/Guide.zh-CN.md")
		if err != nil || len(gotPaths) != 1 || gotPaths[0] != "docs/Guide.ZH-CN.MD" {
			t.Fatalf("expected canonical on-disk path [docs/Guide.ZH-CN.MD], got (%v, %v)", gotPaths, err)
		}
		if _, cached := rsrc.dirEntries["docs"]; !cached {
			t.Fatalf("expected rootDocSource to cache dirEntries for docs/")
		}
		// Direct gitIndexDocSource(HEAD) check: scopes ls-tree to docs/ and caches dirPaths.
		headSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir, refPrefix: "HEAD"}
		headPaths, err := headSrc.FindSiblingsCaseInsensitive("docs/Guide.zh-CN.md")
		if err != nil || len(headPaths) != 1 || headPaths[0] != "docs/Guide.ZH-CN.MD" {
			t.Fatalf("expected HEAD gitIndexDocSource to find [docs/Guide.ZH-CN.MD], got (%v, %v)", headPaths, err)
		}
		if _, cached := headSrc.dirPaths["docs"]; !cached {
			t.Fatalf("expected HEAD gitIndexDocSource to cache dirPaths for docs/")
		}

		// Nested docs directory containing glob metacharacters (docs/[ab]/) must be matched
		// literally on both HEAD ref and staged index (not interpreted as a glob).
		mustWriteRepoFile(t, repoDir, "docs/[ab]/guide.md", []byte("[中文](guide.zh-CN.md)\n# Glob dir\n"))
		mustWriteRepoFile(t, repoDir, "docs/[ab]/guide.zh-CN.md", []byte("[English](guide.md)\n# 通配符目录\n"))
		mustStageGit(t, repoDir, "add", "docs/[ab]/guide.md", "docs/[ab]/guide.zh-CN.md")
		mustStageGit(t, repoDir, "commit", "-m", "add docs dir with glob metacharacters")
		if err := checkBilingualDocsOnRef(context.Background(), repoDir, repoDir, nil, "HEAD", []string{"docs/[ab]/guide.md"}, enabledPolicy, "github.com/org/mixed-case-parity"); err == nil || !strings.Contains(err.Error(), "docs/[ab]/guide.zh-CN.md") {
			t.Fatalf("expected HEAD parity check to match literal docs/[ab]/guide.zh-CN.md, got %v", err)
		}
		globIdxSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir}
		if err := checkBilingualDocsWithSource(globIdxSrc, []string{"docs/[ab]/guide.md"}, map[string]struct{}{"docs/[ab]/guide.md": {}}, eff); err == nil || !strings.Contains(err.Error(), "docs/[ab]/guide.zh-CN.md") {
			t.Fatalf("expected index parity check to match literal docs/[ab]/guide.zh-CN.md, got %v", err)
		}

		// Stage-0 index spec disambiguation: root-level "0:foo.md" must NOT alias "foo.md".
		mustWriteRepoFile(t, repoDir, "foo.md", []byte("# foo\n"))
		mustStageGit(t, repoDir, "add", "foo.md")
		idxSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir}
		if exists, err := idxSrc.Exists("0:foo.md"); err != nil || exists {
			t.Fatalf("expected missing root 0:foo.md not to alias foo.md, got (%v, %v)", exists, err)
		}

		// Non-blob objects (directories named like *.md) must NOT be treated as existing doc siblings or link targets.
		mustWriteRepoFile(t, repoDir, "docs/dir_as_md.zh-CN.md/nested.txt", []byte("nested\n"))
		mustWriteRepoFile(t, repoDir, "docs/dir_as_md.md", []byte("# Regular file\n"))
		mustStageGit(t, repoDir, "add", "docs/dir_as_md.zh-CN.md/nested.txt", "docs/dir_as_md.md")
		mustStageGit(t, repoDir, "commit", "-m", "add directory named like markdown sibling")
		headDirSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir, refPrefix: "HEAD"}
		if exists, err := headDirSrc.Exists("docs/dir_as_md.zh-CN.md"); err != nil || exists {
			t.Fatalf("expected directory tree docs/dir_as_md.zh-CN.md to return exists=false, got (%v, %v)", exists, err)
		}
		if err := checkBilingualDocsOnRef(context.Background(), repoDir, repoDir, nil, "HEAD", []string{"docs/dir_as_md.md"}, enabledPolicy, "github.com/org/mixed-case-parity"); err != nil {
			t.Fatalf("expected directory named docs/dir_as_md.zh-CN.md not to trigger false parity failure, got %v", err)
		}

		// Symlink blobs (mode 120000) must NOT be treated as existing regular documents in index, HEAD, or release trees.
		mustWriteRepoFile(t, repoDir, "docs/sym_doc.md", []byte("[中文](sym_doc.zh-CN.md)\n# Regular\n"))
		if err := os.Symlink("[English](sym_doc.md)", filepath.Join(repoDir, "docs", "sym_doc.zh-CN.md")); err != nil {
			t.Fatalf("create doc symlink: %v", err)
		}
		mustStageGit(t, repoDir, "add", "docs/sym_doc.md", "docs/sym_doc.zh-CN.md")
		symIdxSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir}
		if exists, err := symIdxSrc.Exists("docs/sym_doc.zh-CN.md"); err != nil || exists {
			t.Fatalf("expected staged symlink docs/sym_doc.zh-CN.md to return exists=false, got (%v, %v)", exists, err)
		}
		if _, ok, err := symIdxSrc.ReadPrefix("docs/sym_doc.zh-CN.md", 1024); err != nil || ok {
			t.Fatalf("expected staged symlink ReadPrefix to return ok=false, got (%v, %v)", ok, err)
		}
		mustStageGit(t, repoDir, "commit", "-m", "add symlink doc sibling")
		symHeadSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir, refPrefix: "HEAD"}
		if exists, err := symHeadSrc.Exists("docs/sym_doc.zh-CN.md"); err != nil || exists {
			t.Fatalf("expected committed symlink docs/sym_doc.zh-CN.md to return exists=false, got (%v, %v)", exists, err)
		}
		headOut, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatalf("rev-parse HEAD failed: %v", err)
		}
		headOID := strings.TrimSpace(string(headOut))
		_, treeOIDs, err := listGitTreeFiles(context.Background(), repoDir, repoDir, nil, headOID)
		if err != nil {
			t.Fatalf("listGitTreeFiles failed: %v", err)
		}
		if _, ok := treeOIDs["docs/sym_doc.zh-CN.md"]; ok {
			t.Fatalf("expected listGitTreeFiles to exclude symlink mode 120000 docs/sym_doc.zh-CN.md")
		}
	})

	t.Run("commit-policy rejects case-colliding sibling bypass and symlink parent dir", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "collision-and-symlink")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)

		// Case-collision scenario on case-sensitive FS: tracked docs/foo.md, docs/foo.zh-CN.md,
		// and docs/FOO.md. Updating docs/foo.zh-CN.md + docs/FOO.md must NOT satisfy docs/foo.md.
		mustWriteRepoFile(t, repoDir, "docs/foo.md", []byte("[中文](foo.zh-CN.md)\n# foo\n"))
		mustWriteRepoFile(t, repoDir, "docs/foo.zh-CN.md", []byte("[English](foo.md)\n# foo zh\n"))
		mustWriteRepoFile(t, repoDir, "docs/FOO.md", []byte("# unrelated uppercase\n"))
		if info1, err1 := os.Stat(filepath.Join(repoDir, "docs/foo.md")); err1 == nil {
			if info2, err2 := os.Stat(filepath.Join(repoDir, "docs/FOO.md")); err2 == nil && !os.SameFile(info1, info2) {
				mustStageGit(t, repoDir, "add", "docs/foo.md", "docs/foo.zh-CN.md", "docs/FOO.md")
				mustStageGit(t, repoDir, "commit", "-m", "add colliding docs")
				if err := checkBilingualDocsOnFiles(repoDir, []string{"docs/foo.zh-CN.md", "docs/FOO.md"}, enabledPolicy, "github.com/org/collision-and-symlink"); err == nil || !strings.Contains(err.Error(), "docs/foo.md") {
					t.Fatalf("expected case-colliding docs/FOO.md not to satisfy docs/foo.md parity, got %v", err)
				}
				src := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir}
				eff := resolveEffectiveGitCommitPolicy(enabledPolicy, "github.com/org/collision-and-symlink")
				if err := checkBilingualDocsWithSource(src, []string{"docs/foo.zh-CN.md", "docs/FOO.md"}, map[string]struct{}{"docs/foo.zh-CN.md": {}, "docs/FOO.md": {}}, eff); err == nil || !strings.Contains(err.Error(), "docs/foo.md") {
					t.Fatalf("expected index parity check to reject case-colliding docs/FOO.md bypass, got %v", err)
				}

				// Duplicate localized casing variants: docs/foo.md + docs/foo.zh-CN.md + docs/foo.ZH-CN.MD.
				// Updating docs/foo.md and only one localized variant must still block for the other variant.
				mustWriteRepoFile(t, repoDir, "docs/foo.ZH-CN.MD", []byte("[English](foo.md)\n# foo ZH upper\n"))
				mustStageGit(t, repoDir, "add", "docs/foo.ZH-CN.MD")
				mustStageGit(t, repoDir, "commit", "-m", "add duplicate localized casing variant")
				if err := checkBilingualDocsOnFiles(repoDir, []string{"docs/foo.md", "docs/foo.zh-CN.md"}, enabledPolicy, "github.com/org/collision-and-symlink"); err == nil || !strings.Contains(err.Error(), "docs/foo.ZH-CN.MD") {
					t.Fatalf("expected worktree parity check to require all localized casing variants (docs/foo.ZH-CN.MD), got %v", err)
				}
				src2 := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir}
				if err := checkBilingualDocsWithSource(src2, []string{"docs/foo.md", "docs/foo.zh-CN.md"}, map[string]struct{}{"docs/foo.md": {}, "docs/foo.zh-CN.md": {}}, eff); err == nil || !strings.Contains(err.Error(), "docs/foo.ZH-CN.MD") {
					t.Fatalf("expected index parity check to require all localized casing variants (docs/foo.ZH-CN.MD), got %v", err)
				}
			}
		}

		// Symlinked parent directory ("docs" -> outside dir) must fail closed via SafeRoot.
		symRepo := filepath.Join(t.TempDir(), "github.com", "org", "sym-parent")
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.MkdirAll(symRepo, 0o755); err != nil {
			t.Fatalf("mkdir symRepo: %v", err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatalf("mkdir outside: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(symRepo, "docs")); err == nil {
			if err := checkBilingualDocsOnFiles(symRepo, []string{"docs/a.md"}, enabledPolicy, "github.com/org/sym-parent"); err == nil {
				t.Fatalf("expected symlinked docs parent dir to fail closed, got nil")
			}
		}
	})

	t.Run("ignores global remote.origin.url and enforces remote alignment even when doc flags are false", func(t *testing.T) {
		repoDir := filepath.Join(t.TempDir(), "github.com", "org", "global-origin")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		initReleasePolicyRepo(t, repoDir)

		globalCfg := filepath.Join(t.TempDir(), "global.gitconfig")
		if err := os.WriteFile(globalCfg, []byte("[remote \"origin\"]\n\turl = https://github.com/other/repo.git\n"), 0o600); err != nil {
			t.Fatalf("write global gitconfig: %v", err)
		}
		envWithGlobal := append(append([]string{}, env...), "GIT_CONFIG_GLOBAL="+globalCfg)
		disabledDocs := false
		docsDisabledPolicy := GitCommitPolicy{
			Enabled: true,
			Projects: map[string]GitCommitProjectPolicy{
				"github.com/org/global-origin": {
					BlockReleaseWithDesignDocs: &disabledDocs,
					RequireBilingualParity:     &disabledDocs,
					CheckBilingualLinks:        &disabledDocs,
				},
			},
		}
		if _, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), repoDir, repoDir, "github.com/org/global-origin",
			"master", "v0.7.0", envWithGlobal, docsDisabledPolicy, nil,
		); err == nil || !strings.Contains(err.Error(), "origin remote is not configured") {
			t.Fatalf("expected fail-closed missing local origin error despite GIT_CONFIG_GLOBAL and disabled doc flags, got %v", err)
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
			_, err := evaluateGitReleasePolicyWithEnv(
				context.Background(), repoDir, repoDir, "github.com/org/revspec",
				badRef, "", env, enabledPolicy, nil,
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

		_, err := evaluateGitReleasePolicyWithEnv(
			context.Background(), outerRepo, nestedRepo, "github.com/org/outer",
			"HEAD", "", env, enabledPolicy, nil,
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

	// 3. Remove retired design doc -> local tag_create passes; create_release dry_run
	// does NOT contend on the repo write lock and fails closed when origin is not configured.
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

	releaseWrite, lockErr := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if lockErr != nil {
		t.Fatalf("acquireSyncGitWriteLock: %v", lockErr)
	}
	defer releaseWrite()

	releaseReq.Target = ""
	dryRunCtx, dryRunCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dryRunCancel()
	_, err = mgr.RunForgeWorkflow(dryRunCtx, releaseReq)
	if err == nil || !strings.Contains(err.Error(), "origin remote is not configured") {
		t.Fatalf("expected create_release dry_run to bypass write lock and fail closed on missing origin, got err=%v", err)
	}
}

func TestReleasePolicyBoundedTreeListAndBatchBlobRead(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "github.com", "o", "r")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	initReleasePolicyRepo(t, repoDir)
	mustWriteRepoFile(t, repoDir, "docs/empty.md", []byte(""))
	mustWriteRepoFile(t, repoDir, "docs/large.md", []byte("[中文](large.zh-CN.md)\n"+strings.Repeat("x", 128*1024)))
	mustWriteRepoFile(t, repoDir, "docs/large.zh-CN.md", []byte("[English](large.md)\n# 大文档\n"))
	mustStageGit(t, repoDir, "add", "-A")
	mustStageGit(t, repoDir, "commit", "-m", "add release docs")
	headOut, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v", err)
	}
	headOID := strings.TrimSpace(string(headOut))
	cmdEnv := sanitizedTestEnv()

	// 1. Clean release policy passes with single batched git cat-file --batch read
	// covering empty, normal, and >64KiB markdown blobs.
	pol := GitCommitPolicy{Enabled: true}
	if _, err := evaluateGitReleasePolicyWithEnv(context.Background(), repoDir, repoDir, "github.com/o/r", "HEAD", "", cmdEnv, pol, nil); err != nil {
		t.Fatalf("expected clean release gate with batch blob read to pass, got %v", err)
	}

	// 2. Entry cap on full-tree enumeration fails closed.
	origEntries := maxReleaseTreeEntries
	maxReleaseTreeEntries = 2
	t.Cleanup(func() { maxReleaseTreeEntries = origEntries })
	if _, err := evaluateGitReleasePolicyWithEnv(context.Background(), repoDir, repoDir, "github.com/o/r", headOID, "", cmdEnv, pol, nil); err == nil || !strings.Contains(err.Error(), "exceeded max entries") {
		t.Fatalf("expected entry-cap fail closed on listGitTreeFiles, got %v", err)
	} else {
		assertReleaseErrCode(t, err, errcode.PolicyBlocked)
	}
	maxReleaseTreeEntries = origEntries

	// 4. Bilingual markdown document count cap fails closed.
	origDocs := maxReleaseBilingualDocs
	maxReleaseBilingualDocs = 2
	t.Cleanup(func() { maxReleaseBilingualDocs = origDocs })
	if _, err := evaluateGitReleasePolicyWithEnv(context.Background(), repoDir, repoDir, "github.com/o/r", headOID, "", cmdEnv, pol, nil); err == nil || !strings.Contains(err.Error(), "bilingual markdown document count") {
		t.Fatalf("expected bilingual doc count cap fail closed, got %v", err)
	} else {
		assertReleaseErrCode(t, err, errcode.PolicyBlocked)
	}
	maxReleaseBilingualDocs = origDocs
}

func TestRunGitLsRemoteBoundedTruncatesFailClosed(t *testing.T) {
	bareOrigin := t.TempDir()
	cmd := exec.Command("git", "init", "--bare", bareOrigin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v\n%s", err, out)
	}

	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	initReleasePolicyRepo(t, repoDir)
	headOut, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v", err)
	}
	headOID := strings.TrimSpace(string(headOut))
	mustStageGit(t, repoDir, "remote", "add", "origin", bareOrigin)
	for i := 0; i < 15; i++ {
		mustStageGit(t, repoDir, "tag", fmt.Sprintf("v0.0.%d", i))
	}
	mustStageGit(t, repoDir, "push", "origin", "--all")
	mustStageGit(t, repoDir, "push", "origin", "--tags")

	cmdEnv := security.SetEnvPairs(sanitizedTestEnv(), [][2]string{{"GIT_ALLOW_PROTOCOL", "file"}})
	lsArgs := []string{"ls-remote", "--", "origin", "refs/tags/*"}

	// 1. Under cap: succeeds and returns all remote tags cleanly from stdout only.
	refs, err := execGitLsRemoteBounded(context.Background(), repoDir, lsArgs, cmdEnv, nil, 10*time.Second)
	if err != nil {
		t.Fatalf("expected execGitLsRemoteBounded under cap to succeed, got %v", err)
	}
	if refs["refs/tags/v0.0.14"] != headOID {
		t.Fatalf("expected refs/tags/v0.0.14=%s, got %+v", headOID, refs)
	}

	// 2. Over cap: fails closed instead of silently parsing truncated output.
	origCap := maxReleaseLsRemoteBytes
	maxReleaseLsRemoteBytes = 128
	t.Cleanup(func() { maxReleaseLsRemoteBytes = origCap })
	if _, err := execGitLsRemoteBounded(context.Background(), repoDir, lsArgs, cmdEnv, nil, 10*time.Second); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected execGitLsRemoteBounded over cap to fail closed, got %v", err)
	}
}

func TestFindSiblingsCaseInsensitiveMixedCaseDirectoryComponents(t *testing.T) {
	probeDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(probeDir, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir probe docs: %v", err)
	}
	if err := os.Mkdir(filepath.Join(probeDir, "DOCS"), 0o755); err != nil {
		t.Skip("skipping mixed-case directory collision test on case-insensitive filesystem")
	}

	repoDir := filepath.Join(t.TempDir(), "github.com", "o", "r")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	initReleasePolicyRepo(t, repoDir)
	mustWriteRepoFile(t, repoDir, "docs/guide.md", []byte("[中文](../DOCS/guide.zh-CN.md)\n# Guide\n"))
	mustWriteRepoFile(t, repoDir, "DOCS/guide.zh-CN.md", []byte("[English](../docs/guide.md)\n# 指南\n"))
	mustStageGit(t, repoDir, "add", "-A")
	mustStageGit(t, repoDir, "commit", "-m", "add mixed-case dir bilingual pair")
	cmdEnv := sanitizedTestEnv()

	// 1. Index source finds DOCS/guide.zh-CN.md when querying docs/guide.zh-CN.md.
	idxSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir, cmdEnv: cmdEnv}
	idxMatches, err := idxSrc.FindSiblingsCaseInsensitive("docs/guide.zh-CN.md")
	if err != nil {
		t.Fatalf("index FindSiblingsCaseInsensitive: %v", err)
	}
	if !slices.Contains(idxMatches, "DOCS/guide.zh-CN.md") {
		t.Fatalf("expected index source to find DOCS/guide.zh-CN.md, got %v", idxMatches)
	}

	// 2. Ref source (HEAD) finds DOCS/guide.zh-CN.md when querying docs/guide.zh-CN.md.
	refSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir, refPrefix: "HEAD", cmdEnv: cmdEnv}
	refMatches, err := refSrc.FindSiblingsCaseInsensitive("docs/guide.zh-CN.md")
	if err != nil {
		t.Fatalf("ref FindSiblingsCaseInsensitive: %v", err)
	}
	if !slices.Contains(refMatches, "DOCS/guide.zh-CN.md") {
		t.Fatalf("expected ref source to find DOCS/guide.zh-CN.md, got %v", refMatches)
	}

	// 3. Worktree rootDocSource finds DOCS/guide.zh-CN.md and skips colliding regular files.
	mustWriteRepoFile(t, repoDir, "Docs", []byte("regular file colliding with dir name\n"))
	safeRoot, err := security.OpenSafeRoot(repoDir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()
	wtSrc := &rootDocSource{root: safeRoot}
	wtMatches, err := wtSrc.FindSiblingsCaseInsensitive("docs/guide.zh-CN.md")
	if err != nil {
		t.Fatalf("worktree FindSiblingsCaseInsensitive: %v", err)
	}
	if !slices.Contains(wtMatches, "DOCS/guide.zh-CN.md") {
		t.Fatalf("expected worktree source to find DOCS/guide.zh-CN.md, got %v", wtMatches)
	}
}

func TestFindCaseInsensitivePathsInDirsCumulativeCaps(t *testing.T) {
	listDir := func(curDir string) (map[string][]dirMatchEntry, error) {
		switch curDir {
		case ".":
			return map[string][]dirMatchEntry{
				"docs": {
					{name: "docs", mayBeDir: true},
					{name: "DOCS", mayBeDir: true},
					{name: "Docs", mayBeDir: true},
				},
			}, nil
		default:
			return map[string][]dirMatchEntry{
				"guide.zh-cn.md": {
					{name: "guide.zh-CN.md", isRegularFile: true},
					{name: "GUIDE.ZH-CN.MD", isRegularFile: true},
				},
			}, nil
		}
	}

	// 1. Cumulative directory-probe cap fails closed.
	origProbes := maxDocDirProbes
	maxDocDirProbes = 2
	t.Cleanup(func() { maxDocDirProbes = origProbes })
	if _, err := findCaseInsensitivePathsInDirs("docs", "guide.zh-cn.md", listDir); err == nil || !strings.Contains(err.Error(), "max directory probes") {
		t.Fatalf("expected cumulative directory-probe cap error, got %v", err)
	}
	maxDocDirProbes = origProbes

	// 2. Cumulative match cap fails closed.
	origMatches := maxDocSiblingMatches
	maxDocSiblingMatches = 3
	t.Cleanup(func() { maxDocSiblingMatches = origMatches })
	if _, err := findCaseInsensitivePathsInDirs("docs", "guide.zh-cn.md", listDir); err == nil || !strings.Contains(err.Error(), "max matches") {
		t.Fatalf("expected cumulative sibling-match cap error, got %v", err)
	}
}

func TestRootDocSourceIgnoresDirectoryNamedLikeDocSibling(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "github.com", "o", "r")
	if err := os.MkdirAll(filepath.Join(repoDir, "docs", "dir_as_md.zh-CN.md"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	mustWriteRepoFile(t, repoDir, "docs/dir_as_md.md", []byte("# Doc\n"))

	safeRoot, err := security.OpenSafeRoot(repoDir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()
	wtSrc := &rootDocSource{root: safeRoot}

	exists, err := wtSrc.Exists("docs/dir_as_md.zh-CN.md")
	if err != nil || exists {
		t.Fatalf("expected directory-named sibling to return (false, nil), got (%v, %v)", exists, err)
	}
	matches, err := wtSrc.FindSiblingsCaseInsensitive("docs/dir_as_md.zh-CN.md")
	if err != nil || len(matches) != 0 {
		t.Fatalf("expected FindSiblingsCaseInsensitive to ignore directory sibling without error, got matches=%v err=%v", matches, err)
	}
}

func TestFindSiblingsCaseInsensitiveNonASCIIParity(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "github.com", "o", "r")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	initReleasePolicyRepo(t, repoDir)
	mustWriteRepoFile(t, repoDir, "docs/é.md", []byte("# Doc\n"))
	mustWriteRepoFile(t, repoDir, "docs/É.zh-CN.md", []byte("# 文档\n"))
	mustStageGit(t, repoDir, "add", "-A")
	mustStageGit(t, repoDir, "commit", "-m", "add non-ascii case variant docs")
	cmdEnv := sanitizedTestEnv()

	idxSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir, cmdEnv: cmdEnv}
	idxMatches, err := idxSrc.FindSiblingsCaseInsensitive("docs/é.zh-CN.md")
	if err != nil {
		t.Fatalf("index FindSiblingsCaseInsensitive: %v", err)
	}
	refSrc := &gitIndexDocSource{ctx: context.Background(), repoRoot: repoDir, resolvedDir: repoDir, refPrefix: "HEAD", cmdEnv: cmdEnv}
	refMatches, err := refSrc.FindSiblingsCaseInsensitive("docs/é.zh-CN.md")
	if err != nil {
		t.Fatalf("ref FindSiblingsCaseInsensitive: %v", err)
	}
	safeRoot, err := security.OpenSafeRoot(repoDir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()
	wtSrc := &rootDocSource{root: safeRoot}
	wtMatches, err := wtSrc.FindSiblingsCaseInsensitive("docs/é.zh-CN.md")
	if err != nil {
		t.Fatalf("worktree FindSiblingsCaseInsensitive: %v", err)
	}
	if !slices.Equal(idxMatches, refMatches) || !slices.Equal(idxMatches, wtMatches) {
		t.Fatalf("expected identical ASCII-only case folding across index/ref/worktree, got idx=%v ref=%v wt=%v", idxMatches, refMatches, wtMatches)
	}
}

func TestGoGitDocSourcesHonorContextCancellation(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "github.com", "o", "r")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	initReleasePolicyRepo(t, repoDir)
	mustWriteRepoFile(t, repoDir, "docs/guide.md", []byte("[中文](guide.zh-CN.md)\n# Guide\n"))
	mustWriteRepoFile(t, repoDir, "docs/guide.zh-CN.md", []byte("[English](guide.md)\n# 指南\n"))
	mustStageGit(t, repoDir, "add", "-A")
	mustStageGit(t, repoDir, "commit", "-m", "add bilingual docs")
	headOut, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v", err)
	}
	headOID := strings.TrimSpace(string(headOut))
	cmdEnv := sanitizedTestEnv()

	// 1. Pre-warmed index and ref sources honor subsequent context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	safeRoot, err := security.OpenSafeRoot(repoDir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()
	idxSrc := &gitIndexDocSource{
		ctx:               ctx,
		repoRoot:          repoDir,
		resolvedDir:       repoDir,
		cmdEnv:            cmdEnv,
		root:              safeRoot,
		worktreeOverrides: map[string]struct{}{"docs/guide.zh-CN.md": {}},
	}
	if _, _, err := idxSrc.ReadPrefix("docs/guide.md", 64); err != nil {
		t.Fatalf("warm index ReadPrefix: %v", err)
	}
	if ok, err := idxSrc.Exists("docs/guide.zh-CN.md"); err != nil || !ok {
		t.Fatalf("warm overridden Exists = (%v, %v), want (true, nil)", ok, err)
	}
	refSrc := &gitIndexDocSource{ctx: ctx, repoRoot: repoDir, resolvedDir: repoDir, refPrefix: "HEAD", cmdEnv: cmdEnv}
	if _, err := refSrc.FindSiblingsCaseInsensitive("docs/guide.zh-CN.md"); err != nil {
		t.Fatalf("warm ref FindSiblingsCaseInsensitive: %v", err)
	}
	cancel()
	if _, err := idxSrc.Exists("docs/guide.zh-CN.md"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from overridden Exists, got %v", err)
	}
	if _, err := idxSrc.Exists("docs/guide.md"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from cached index Exists, got %v", err)
	}
	if _, _, err := idxSrc.Size("docs/guide.md"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from cached index Size, got %v", err)
	}
	if _, _, err := idxSrc.ReadPrefix("docs/guide.md", 64); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from cached index ReadPrefix, got %v", err)
	}
	if _, err := refSrc.FindSiblingsCaseInsensitive("docs/guide.zh-CN.md"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from cached ref FindSiblingsCaseInsensitive, got %v", err)
	}

	// 2. checkReleaseBilingualDocs honors canceled context.
	treeFiles, treeOIDs, err := listGitTreeFiles(context.Background(), repoDir, repoDir, cmdEnv, headOID)
	if err != nil {
		t.Fatalf("listGitTreeFiles: %v", err)
	}
	eff := effectiveGitCommitPolicy{
		requireBilingualParity: true,
		checkBilingualLinks:    true,
	}
	if err := checkReleaseBilingualDocs(ctx, repoDir, repoDir, cmdEnv, "HEAD", headOID, treeFiles, treeOIDs, eff); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from checkReleaseBilingualDocs, got %v", err)
	}
}

func TestValidatedReleaseTarget_Helpers(t *testing.T) {
	disabled := ValidatedReleaseTarget{}
	if disabled.PolicyEnabled() || disabled.CommitOID() != "" || disabled.RemoteVerified() {
		t.Fatalf("zero ValidatedReleaseTarget must report disabled: %+v", disabled)
	}
	if got, err := disabled.ResolveForgeTarget(" master "); err != nil || got != "master" {
		t.Fatalf("disabled ResolveForgeTarget = (%q, %v), want (master, nil)", got, err)
	}

	malformedEnabled := ValidatedReleaseTarget{policyEnabled: true}
	if _, err := malformedEnabled.ResolveForgeTarget("master"); err == nil {
		t.Fatalf("expected enabled proof without commit OID to fail closed")
	}

	enabled := ValidatedReleaseTarget{
		policyEnabled:  true,
		commitOID:      "0123456789abcdef0123456789abcdef01234567",
		remoteVerified: true,
	}
	if !enabled.PolicyEnabled() || !enabled.RemoteVerified() || enabled.CommitOID() != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("unexpected enabled getters: %+v", enabled)
	}
	if got, err := enabled.ResolveForgeTarget("master"); err != nil || got != enabled.CommitOID() {
		t.Fatalf("enabled ResolveForgeTarget(master) = (%q, %v), want (%q, nil)", got, err, enabled.CommitOID())
	}
	if got, err := enabled.ResolveForgeTarget(""); err != nil || got != "" {
		t.Fatalf("enabled ResolveForgeTarget(empty) = (%q, %v), want (empty, nil)", got, err)
	}

	// pinGitTagCreateTarget replaces verified explicit ref, appends when implicit HEAD,
	// and fails closed on empty OID or mismatched suffix.
	if got, err := pinGitTagCreateTarget([]string{"tag", "-a", "v1.0.0", "-m", "msg"}, "", enabled.CommitOID()); err != nil || len(got) != 6 || got[5] != enabled.CommitOID() {
		t.Fatalf("pinGitTagCreateTarget(implicit HEAD) = (%v, %v)", got, err)
	}
	if got, err := pinGitTagCreateTarget([]string{"tag", "v1.0.0", "master"}, "master", enabled.CommitOID()); err != nil || len(got) != 3 || got[2] != enabled.CommitOID() {
		t.Fatalf("pinGitTagCreateTarget(explicit ref) = (%v, %v)", got, err)
	}
	if _, err := pinGitTagCreateTarget([]string{"tag", "v1.0.0", "other"}, "master", enabled.CommitOID()); err == nil {
		t.Fatalf("expected pinGitTagCreateTarget to fail closed when suffix does not match callerRef")
	}
	if _, err := pinGitTagCreateTarget([]string{"tag", "v1.0.0"}, "", ""); err == nil {
		t.Fatalf("expected pinGitTagCreateTarget to fail closed on empty commitOID")
	}
}

func TestRunGitWorkflow_TagCreatePinsValidatedOIDAndDisabledPath(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	initReleasePolicyRepo(t, repoDir)

	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("resolve real git: %v", err)
	}
	logFile := filepath.Join(t.TempDir(), "git-argv.log")
	binDir := t.TempDir()
	wrapper := filepath.Join(binDir, "git")
	wrapperScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + logFile + "'\nexec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(wrapperScript), 0o755); err != nil {
		t.Fatalf("write git wrapper: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	revParse := func(ref string) string {
		t.Helper()
		cmd := exec.Command(realGit, "rev-parse", ref)
		cmd.Dir = repoDir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git rev-parse %s failed: %v (%s)", ref, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	lastTagArgv := func() string {
		t.Helper()
		raw, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read git argv log: %v", err)
		}
		var last string
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.Contains(line, " tag ") {
				last = line
			}
		}
		return last
	}
	expectedOID := revParse("HEAD")

	// 1a. Enabled policy (annotated tag + explicit Ref "HEAD"): executed git tag argv must pin expectedOID, not "HEAD".
	mgr.controlPolicy.gitCommitPolicy = GitCommitPolicy{Enabled: true}
	res, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Project: proj,
		WorkDir: proj,
		Action:  "tag_create",
		Tag:     "v0.6.0-pinned",
		Ref:     "HEAD",
		Message: "release pinned",
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("enabled tag_create failed: res=%+v err=%v", res, err)
	}
	if gotOID := revParse("v0.6.0-pinned^{commit}"); gotOID != expectedOID {
		t.Fatalf("pinned tag points to %s, want %s", gotOID, expectedOID)
	}
	if argv := lastTagArgv(); !strings.HasSuffix(argv, " "+expectedOID) || strings.HasSuffix(argv, " HEAD") {
		t.Fatalf("enabled annotated tag_create did not pin validated OID in git argv: %q", argv)
	}

	// 1b. Enabled policy (lightweight tag + implicit Ref ""): executed git tag argv must still append expectedOID.
	res1b, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Project: proj,
		WorkDir: proj,
		Action:  "tag_create",
		Tag:     "v0.6.0-pinned-implicit",
	})
	if err != nil || res1b.ExitCode != 0 {
		t.Fatalf("enabled implicit-ref tag_create failed: res=%+v err=%v", res1b, err)
	}
	if gotOID := revParse("v0.6.0-pinned-implicit^{commit}"); gotOID != expectedOID {
		t.Fatalf("implicit-ref pinned tag points to %s, want %s", gotOID, expectedOID)
	}
	if argv := lastTagArgv(); !strings.HasSuffix(argv, " "+expectedOID) {
		t.Fatalf("enabled implicit-ref tag_create did not pin validated OID in git argv: %q", argv)
	}

	// 2. Disabled policy: tag_create passes caller Ref "HEAD" through unpinned even when docs/design/*.md is present.
	mustWriteRepoFile(t, repoDir, "docs/design/draft.md", []byte("# Draft\n"))
	mustStageGit(t, repoDir, "add", "docs/design/draft.md")
	mustStageGit(t, repoDir, "commit", "-m", "add draft design doc")
	draftOID := revParse("HEAD")

	mgr.controlPolicy.gitCommitPolicy = GitCommitPolicy{Enabled: false}
	res2, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Project: proj,
		WorkDir: proj,
		Action:  "tag_create",
		Tag:     "v0.6.0-disabled",
		Ref:     "HEAD",
	})
	if err != nil || res2.ExitCode != 0 {
		t.Fatalf("disabled tag_create failed: res=%+v err=%v", res2, err)
	}
	if gotOID2 := revParse("v0.6.0-disabled^{commit}"); gotOID2 != draftOID {
		t.Fatalf("disabled-policy tag points to %s, want %s", gotOID2, draftOID)
	}
	if argv := lastTagArgv(); !strings.HasSuffix(argv, " HEAD") {
		t.Fatalf("disabled tag_create expected raw caller ref HEAD in git argv, got: %q", argv)
	}
}

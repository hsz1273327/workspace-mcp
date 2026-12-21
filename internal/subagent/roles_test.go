package subagent

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestResolveRolePolicyRoutingAndOverrideGuards(t *testing.T) {
	cfg := config.SubagentConfig{
		Roles: map[string]config.SubagentRoleConfig{
			"clerk": {
				Model:              "gemini-2.5-flash",
				LLMProvider:        "google",
				ExecMode:           "direct",
				WritablePaths:      []string{"docs/**", "README*.md"},
				DeniedPaths:        []string{"Dockerfile", ".github/workflows/**"},
				AllowWriteOverride: false,
				Timeout:            config.Duration{Duration: 15 * time.Minute},
			},
			"assistant": {
				Model:              "claude-sonnet",
				LLMProvider:        "anthropic",
				ExecMode:           "devcontainer",
				WritablePaths:      []string{"**/*_test.go", "tests/**"},
				DeniedPaths:        []string{"Dockerfile", ".github/workflows/**"},
				AllowWriteOverride: true,
			},
		},
	}

	// Missing role when roles are configured -> rejected
	if _, err := ResolveRolePolicy(cfg, "", nil); err == nil || !strings.Contains(err.Error(), "specify role") {
		t.Fatalf("expected missing role error, got: %v", err)
	}

	// clerk cannot override writable_paths
	if _, err := ResolveRolePolicy(cfg, "clerk", []string{"internal/**"}); err == nil || !strings.Contains(err.Error(), "allow_write_override=false") {
		t.Fatalf("expected clerk override rejection, got: %v", err)
	}

	// clerk default routing
	clerkPol, err := ResolveRolePolicy(cfg, "clerk", nil)
	if err != nil {
		t.Fatalf("ResolveRolePolicy(clerk): %v", err)
	}
	if clerkPol.Model != "gemini-2.5-flash" || clerkPol.Provider != "google" || clerkPol.ExecMode != "subagent" || !clerkPol.EnforceScope {
		t.Fatalf("unexpected clerk policy: %+v", clerkPol)
	}

	// assistant override conflicting with denied_paths -> rejected
	if _, err := ResolveRolePolicy(cfg, "assistant", []string{"Dockerfile"}); err == nil || !strings.Contains(err.Error(), "denied_paths") {
		t.Fatalf("expected denied_paths conflict rejection, got: %v", err)
	}

	// assistant valid narrow override -> accepted
	asstPol, err := ResolveRolePolicy(cfg, "assistant", []string{"internal/helper/**"})
	if err != nil {
		t.Fatalf("ResolveRolePolicy(assistant override): %v", err)
	}
	if asstPol.ExecMode != "devcontainer" || len(asstPol.WritablePaths) != 1 || asstPol.WritablePaths[0] != "internal/helper/**" {
		t.Fatalf("unexpected assistant policy: %+v", asstPol)
	}
}

func TestEnforceWritePolicyRollbackAndPreservation(t *testing.T) {
	repoRoot := t.TempDir()
	for _, dir := range []string{"docs", "internal"} {
		if err := os.MkdirAll(filepath.Join(repoRoot, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "internal", "core.go"), []byte("package internal\n// original core\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "internal", "core_test.go"), []byte("package internal\n// original test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "docs", "guide.md"), []byte("# Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Capture baseline before assistant runs
	snap, err := CaptureWorkspaceSnapshot(repoRoot)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Simulate assistant making:
	// 1) Legal edit to internal/core_test.go
	// 2) Illegal edit to internal/core.go
	// 3) Illegal creation of internal/evil.go
	// 4) Illegal deletion of Dockerfile
	if err := os.WriteFile(filepath.Join(repoRoot, "internal", "core_test.go"), []byte("package internal\n// updated test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "internal", "core.go"), []byte("package internal\n// UNAUTHORIZED EDIT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "internal", "evil.go"), []byte("package internal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repoRoot, "Dockerfile")); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repoRoot, []string{"**/*_test.go"}, []string{".git/**", "Dockerfile"})
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation {
		t.Fatal("expected policy_violation=true")
	}
	if len(audit.AllowedChanges) != 1 || audit.AllowedChanges[0] != "internal/core_test.go" {
		t.Fatalf("expected only internal/core_test.go allowed, got: %v", audit.AllowedChanges)
	}
	if len(audit.ViolatedPaths) != 3 || len(audit.RolledBackPaths) != 3 {
		t.Fatalf("expected 3 violations rolled back, got violated=%v rolled_back=%v", audit.ViolatedPaths, audit.RolledBackPaths)
	}

	// Verify legal edit preserved and all 3 violations rolled back!
	if got, _ := os.ReadFile(filepath.Join(repoRoot, "internal", "core_test.go")); !strings.Contains(string(got), "updated test") {
		t.Fatalf("legal test edit was lost: %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(repoRoot, "internal", "core.go")); !strings.Contains(string(got), "original core") {
		t.Fatalf("illegal core.go edit was not rolled back: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "internal", "evil.go")); !os.IsNotExist(err) {
		t.Fatal("illegal created file internal/evil.go was not removed")
	}
	if got, err := os.ReadFile(filepath.Join(repoRoot, "Dockerfile")); err != nil || string(got) != "FROM scratch\n" {
		t.Fatalf("deleted Dockerfile was not restored: got=%q err=%v", string(got), err)
	}

	footer := FormatWritePolicyFooter(audit)
	if !strings.Contains(footer, "policy_violation: true") || !strings.Contains(footer, "internal/core.go") {
		t.Fatalf("unexpected policy violation footer:\n%s", footer)
	}

	// Verify DeriveLandlockRWDirs narrows clerk to docs dir only.
	clerkDirs := DeriveLandlockRWDirs(repoRoot, []string{"docs/**"})
	if len(clerkDirs) != 1 || clerkDirs[0] != filepath.Join(repoRoot, "docs") {
		t.Fatalf("expected Landlock RW dir to be docs only, got: %v", clerkDirs)
	}
}

func TestEnforceWritePolicyRollsBackSymlinksAndGitMetadata(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	origGitConfig := "[core]\n\trepositoryformatversion = 0\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte(origGitConfig), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Simulate rogue subagent planting a symlink inside allowed docs/, poisoning .git/config, and planting a hook.
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "docs", "leak.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("[core]\n\tsshCommand = evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "hooks", "pre-commit"), []byte("#!/bin/sh\necho pwn\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected policy_violation=true for symlink and .git edits, got %+v", audit)
	}
	if _, err := os.Lstat(filepath.Join(repo, "docs", "leak.md")); !os.IsNotExist(err) {
		t.Fatalf("expected planted symlink to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
		t.Fatalf("expected planted git hook to be removed, stat err=%v", err)
	}
	gotCfg, err := os.ReadFile(filepath.Join(repo, ".git", "config"))
	if err != nil || string(gotCfg) != origGitConfig {
		t.Fatalf("expected .git/config to be restored to original, got %q (err=%v)", string(gotCfg), err)
	}
}

func TestEnforceWritePolicyRestoresFileReplacedBySymlinkOrDirectory(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "internal"), 0o755); err != nil {
		t.Fatal(err)
	}
	origCore := "package core\n// protected\n"
	origOther := "package other\n// protected\n"
	if err := os.WriteFile(filepath.Join(repo, "internal", "core.go"), []byte(origCore), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "other.go"), []byte(origOther), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// 1. Replace protected file internal/core.go with a symlink.
	if err := os.Remove(filepath.Join(repo, "internal", "core.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "internal", "core.go")); err != nil {
		t.Fatal(err)
	}

	// 2. Replace protected file internal/other.go with a non-empty directory.
	if err := os.Remove(filepath.Join(repo, "internal", "other.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "internal", "other.go", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "other.go", "nested", "x"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected policy_violation=true, got %+v", audit)
	}

	// Both protected files MUST be restored as regular files with original content.
	infoCore, err := os.Lstat(filepath.Join(repo, "internal", "core.go"))
	if err != nil || !infoCore.Mode().IsRegular() {
		t.Fatalf("expected internal/core.go to be restored as regular file, info=%v err=%v", infoCore, err)
	}
	if got, _ := os.ReadFile(filepath.Join(repo, "internal", "core.go")); string(got) != origCore {
		t.Fatalf("expected internal/core.go content %q, got %q", origCore, string(got))
	}

	infoOther, err := os.Lstat(filepath.Join(repo, "internal", "other.go"))
	if err != nil || !infoOther.Mode().IsRegular() {
		t.Fatalf("expected internal/other.go to be restored as regular file, info=%v err=%v", infoOther, err)
	}
	if got, _ := os.ReadFile(filepath.Join(repo, "internal", "other.go")); string(got) != origOther {
		t.Fatalf("expected internal/other.go content %q, got %q", origOther, string(got))
	}
}

func TestEnforceWritePolicyDetectsSkippedDirsAndFullGitSubtree(t *testing.T) {
	repo := t.TempDir()
	for _, rel := range []string{
		"docs/guide.md",
		"vendor/pkg/lib.go",
		".git/HEAD",
		".git/logs/HEAD",
		".git/objects/info/packs",
	} {
		p := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("orig-"+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// 1. Modify an existing file inside vendor/ (same byte length to catch coarse-mtime skips).
	if err := os.WriteFile(filepath.Join(repo, "vendor", "pkg", "lib.go"), []byte("evil-vendor/pkg/lib.go\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 2. Create a brand-new node_modules/ directory with a payload file.
	if err := os.MkdirAll(filepath.Join(repo, "node_modules", "evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "node_modules", "evil", "index.js"), []byte("pwn"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 3. Create .git/COMMIT_EDITMSG, modify .git/logs/HEAD, and plant a file in .git/objects/.
	if err := os.WriteFile(filepath.Join(repo, ".git", "COMMIT_EDITMSG"), []byte("forged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "logs", "HEAD"), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "objects", "info", "packs"), []byte("tampered-pack\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err == nil {
		t.Fatalf("expected fail-closed error for unrestorable skippedDirs modifications, got nil (audit=%+v)", audit)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected policy_violation=true, got %+v", audit)
	}
	hasViolated := func(target string) bool {
		for _, p := range audit.ViolatedPaths {
			if p == target {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"vendor", "node_modules", ".git/COMMIT_EDITMSG", ".git/logs/HEAD", ".git/objects"} {
		if !hasViolated(want) {
			t.Fatalf("expected %q in ViolatedPaths, got %v", want, audit.ViolatedPaths)
		}
	}
	// Newly created node_modules and .git/COMMIT_EDITMSG must be removed; .git/logs/HEAD restored.
	if _, err := os.Lstat(filepath.Join(repo, "node_modules")); !os.IsNotExist(err) {
		t.Fatalf("expected newly created node_modules to be rolled back, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(repo, ".git", "COMMIT_EDITMSG")); !os.IsNotExist(err) {
		t.Fatalf("expected newly created .git/COMMIT_EDITMSG to be rolled back, err=%v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(repo, ".git", "logs", "HEAD")); string(got) != "orig-.git/logs/HEAD\n" {
		t.Fatalf("expected .git/logs/HEAD to be restored, got %q", string(got))
	}
	hasUnrestored := func(target string) bool {
		for _, p := range audit.UnrestoredPaths {
			if p == target {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"vendor", ".git/objects"} {
		if !hasUnrestored(want) {
			t.Fatalf("expected %q in UnrestoredPaths, got %v", want, audit.UnrestoredPaths)
		}
	}
	if footer := FormatWritePolicyFooter(audit); !strings.Contains(footer, "INCOMPLETE ROLLBACK") {
		t.Fatalf("expected INCOMPLETE ROLLBACK in footer, got:\n%s", footer)
	}
}

func TestCaptureRegularFileZeroRemainingBudgetFallsBackToHash(t *testing.T) {
	repo := t.TempDir()
	emptyPath := filepath.Join(repo, "empty.txt")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	safeRoot, err := security.OpenSafeRoot(repo)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()

	capturedBytes := int64(maxSnapshotTotalBytes)
	var hashedBytes int64
	entry, err := captureRegularFile(safeRoot, "empty.txt", info, true, &capturedBytes, &hashedBytes)
	if err != nil {
		t.Fatalf("captureRegularFile: %v", err)
	}
	if entry.captured || len(entry.data) != 0 {
		t.Fatalf("expected hash-only fallback when remaining budget is 0, got captured=%v len=%d", entry.captured, len(entry.data))
	}
	if wantHash := sha256.Sum256(nil); entry.hash != wantHash {
		t.Fatalf("hash mismatch: got %x, want %x", entry.hash, wantHash)
	}
}

func TestEnforceWritePolicyRejectsBackslashFilenameOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("literal backslash filenames are Unix-specific")
	}
	if matchesRoleAnyGlob("docs\\evil.go", []string{"docs/**"}) {
		t.Fatalf("expected docs\\evil.go to be denied by docs/** on Unix")
	}
	repo := t.TempDir()
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	evilPath := filepath.Join(repo, "docs\\evil.go")
	if err := os.WriteFile(evilPath, []byte("package evil\n"), 0o644); err != nil {
		t.Fatalf("write backslash file: %v", err)
	}
	//Why: SafeRoot rejects literal backslashes in relative paths, so post-run
	// snapshot fails closed instead of allowing a backslash-named root file.
	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err == nil && !audit.PolicyViolation {
		t.Fatalf("expected EnforceWritePolicy to fail closed or flag violation for docs\\evil.go, got audit=%+v", audit)
	}
	if err == nil {
		if _, statErr := os.Lstat(evilPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected docs\\evil.go to be rolled back, err=%v", statErr)
		}
	}
}

func TestResolveRolePolicyNoRolesRejectsGitOverlapOverride(t *testing.T) {
	if _, err := ResolveRolePolicy(config.SubagentConfig{}, "", []string{"**"}); err == nil {
		t.Fatalf("expected no-roles override \"**\" to be rejected due to .git overlap")
	}
	pol, err := ResolveRolePolicy(config.SubagentConfig{}, "", []string{"docs/**"})
	if err != nil {
		t.Fatalf("expected narrow no-roles override \"docs/**\" to succeed, got: %v", err)
	}
	if !pol.EnforceScope || len(pol.WritablePaths) != 1 || pol.WritablePaths[0] != "docs/**" {
		t.Fatalf("unexpected resolved policy: %+v", pol)
	}
}

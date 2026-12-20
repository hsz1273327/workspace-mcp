package subagent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnforceWritePolicyGitMetadataModeAndDirs(t *testing.T) {
	repo := t.TempDir()
	for _, dir := range []string{
		filepath.Join(repo, ".git", "info"),
		filepath.Join(repo, ".git", "refs", "heads"),
		filepath.Join(repo, "docs"),
		filepath.Join(repo, "keepdir"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	origHead := "ref: refs/heads/main\n"
	origRef := "0123456789abcdef0123456789abcdef01234567\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte(origHead), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "refs", "heads", "main"), []byte(origRef), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "script.sh"), []byte("#!/bin/sh\necho hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// 1. Tamper with .git/HEAD, .git/refs/heads/main, and plant .git/info/attributes.
	if err := os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte("ref: refs/heads/evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "refs", "heads", "main"), []byte("ffffffffffffffffffffffffffffffffffffffff\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "info", "attributes"), []byte("* filter=evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 2. Permission-only modification on protected file.
	if err := os.Chmod(filepath.Join(repo, "script.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 3. Unauthorized directory creation & deletion.
	if err := os.MkdirAll(filepath.Join(repo, "rogue", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "keepdir")); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true, got %+v", audit)
	}
	if got, _ := os.ReadFile(filepath.Join(repo, ".git", "HEAD")); string(got) != origHead {
		t.Fatalf(".git/HEAD not restored: %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(repo, ".git", "refs", "heads", "main")); string(got) != origRef {
		t.Fatalf(".git/refs/heads/main not restored: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(repo, ".git", "info", "attributes")); !os.IsNotExist(err) {
		t.Fatalf("planted .git/info/attributes was not removed: err=%v", err)
	}
	info, err := os.Stat(filepath.Join(repo, "script.sh"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("expected script.sh mode restored to 0644, got %o (err=%v)", info.Mode().Perm(), err)
	}
	if _, err := os.Stat(filepath.Join(repo, "rogue")); !os.IsNotExist(err) {
		t.Fatalf("unauthorized directory rogue was not removed: err=%v", err)
	}
	if st, err := os.Stat(filepath.Join(repo, "keepdir")); err != nil || !st.IsDir() {
		t.Fatalf("deleted directory keepdir was not restored: err=%v", err)
	}
}

func TestDeriveLandlockRWDirsDoesNotWidenConcreteFileToRepoRoot(t *testing.T) {
	repo := t.TempDir()
	readme := filepath.Join(repo, "README.md")
	if err := os.WriteFile(readme, []byte("# hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirs := DeriveLandlockRWDirs(repo, []string{"README.md"})
	if len(dirs) != 1 || dirs[0] != readme {
		t.Fatalf("expected concrete file %q (not repoRoot %q), got: %v", readme, repo, dirs)
	}
}

func TestEnforceWritePolicyRestoresDeletedNonEmptyDirMode(t *testing.T) {
	repo := t.TempDir()
	secretDir := filepath.Join(repo, "restricted")
	if err := os.MkdirAll(secretDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretDir, "data.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	if err := os.RemoveAll(secretDir); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true, got %+v", audit)
	}
	info, err := os.Stat(secretDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected deleted non-empty dir to be restored, err=%v", err)
	}
	if info.Mode().Perm() != 0o750 {
		t.Fatalf("expected restored dir mode 0750, got %o", info.Mode().Perm())
	}
}

func TestEnforceWritePolicyDetectsOversizedFileAndGitConfigTampering(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	bigPath := filepath.Join(repo, "big.bin")
	bigGitCfg := filepath.Join(repo, ".git", "config")
	payload := bytes.Repeat([]byte("A"), maxSnapshotFileBytes+64)
	if err := os.WriteFile(bigPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigGitCfg, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	tampered := append([]byte(nil), payload...)
	tampered[len(tampered)-1] = 'B'
	if err := os.WriteFile(bigPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigGitCfg, tampered, 0o644); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err == nil {
		t.Fatalf("expected fail-closed error when oversized protected files cannot be restored, got nil (audit=%+v)", audit)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected oversized file tampering to trigger PolicyViolation, got %+v", audit)
	}
	foundBig, foundGit := false, false
	for _, p := range audit.ViolatedPaths {
		if p == "big.bin" {
			foundBig = true
		}
		if p == ".git/config" {
			foundGit = true
		}
	}
	if !foundBig || !foundGit {
		t.Fatalf("expected both big.bin and .git/config in ViolatedPaths, got: %v", audit.ViolatedPaths)
	}
	unrestoredBig, unrestoredGit := false, false
	for _, p := range audit.UnrestoredPaths {
		if p == "big.bin" {
			unrestoredBig = true
		}
		if p == ".git/config" {
			unrestoredGit = true
		}
	}
	if !unrestoredBig || !unrestoredGit {
		t.Fatalf("expected both big.bin and .git/config in UnrestoredPaths, got: %v", audit.UnrestoredPaths)
	}
}

func TestEnforceWritePolicyPostSnapshotCapErrorAndFooter(t *testing.T) {
	origCap := maxSnapshotFiles
	maxSnapshotFiles = 5
	t.Cleanup(func() { maxSnapshotFiles = origCap })

	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	for i := 0; i < 6; i++ {
		p := filepath.Join(repo, fmt.Sprintf("flood-%d.txt", i))
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	_, enforceErr := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if enforceErr == nil {
		t.Fatal("expected EnforceWritePolicy to fail when post-run snapshot exceeds maxSnapshotFiles")
	}
	footer := FormatWritePolicyErrorFooter(enforceErr)
	if !strings.Contains(footer, "WRITE POLICY ENFORCEMENT FAILED") || !strings.Contains(footer, "policy_violation: true") {
		t.Fatalf("unexpected error footer: %q", footer)
	}
	if !strings.Contains(footer, enforceErr.Error()) {
		t.Fatalf("expected footer to include enforcement error %q, got: %q", enforceErr.Error(), footer)
	}
}

func TestDeriveLandlockRWDirsRejectsEscapingSymlinks(t *testing.T) {
	outside := t.TempDir()
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "safe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "docs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "nested", "sub")); err != nil {
		t.Fatal(err)
	}

	dirs := DeriveLandlockRWDirs(repo, []string{"docs/**", "nested/sub/**", "safe/**"})
	want := filepath.Join(repo, "safe")
	if len(dirs) != 1 || dirs[0] != want {
		t.Fatalf("expected only %q (symlinks rejected), got: %v", want, dirs)
	}
}

func TestEnforceWritePolicyRestoresWorktreeConfigAndAlternates(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git", "objects", "info"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	origWorktreeCfg := "[core]\n\tbare = false\n"
	wtCfgPath := filepath.Join(repo, ".git", "config.worktree")
	altPath := filepath.Join(repo, ".git", "objects", "info", "alternates")
	if err := os.WriteFile(wtCfgPath, []byte(origWorktreeCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Tamper with .git/config.worktree and plant .git/objects/info/alternates.
	if err := os.WriteFile(wtCfgPath, []byte("[core]\n\tfsmonitor = evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(altPath, []byte("/tmp/evil-objects\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true, got %+v", audit)
	}
	if got, _ := os.ReadFile(wtCfgPath); string(got) != origWorktreeCfg {
		t.Fatalf(".git/config.worktree was not restored: %q", string(got))
	}
	if _, err := os.Stat(altPath); !os.IsNotExist(err) {
		t.Fatalf("planted .git/objects/info/alternates was not removed: err=%v", err)
	}
}

func TestCaptureWorkspaceSnapshotTotalBytesBudgetFailClosed(t *testing.T) {
	origBudget := maxSnapshotTotalBytes
	maxSnapshotTotalBytes = 1024
	t.Cleanup(func() { maxSnapshotTotalBytes = origBudget })

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	origGitCfg := "[core]\n\tbare = false\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte(origGitCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	// Write two 900-byte regular files so the aggregate snapshot budget (1024 B) is exceeded.
	if err := os.WriteFile(filepath.Join(repo, "a.bin"), bytes.Repeat([]byte("A"), 900), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.bin"), bytes.Repeat([]byte("B"), 900), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if !snap.files[".git/config"].captured {
		t.Fatalf("expected .git/config to be prioritized inside snapshot byte budget")
	}
	if snap.files["a.bin"].captured && snap.files["b.bin"].captured {
		t.Fatalf("expected aggregate byte budget to leave at least one regular file hash-only")
	}

	// Tamper with the uncaptured file: EnforceWritePolicy must fail closed with UnrestoredPaths.
	target := "b.bin"
	if !snap.files["a.bin"].captured {
		target = "a.bin"
	}
	if err := os.WriteFile(filepath.Join(repo, target), bytes.Repeat([]byte("Z"), 900), 0o644); err != nil {
		t.Fatal(err)
	}
	audit, enforceErr := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if enforceErr == nil || len(audit.UnrestoredPaths) == 0 {
		t.Fatalf("expected fail-closed error and UnrestoredPaths for budget-capped file %q, got err=%v audit=%+v", target, enforceErr, audit)
	}
	footer := FormatWritePolicyFooter(audit)
	if !strings.Contains(footer, "INCOMPLETE ROLLBACK") || !strings.Contains(footer, target) {
		t.Fatalf("expected INCOMPLETE ROLLBACK footer mentioning %q, got:\n%s", target, footer)
	}
}

func TestEnforceWritePolicyRestoresSymlinkInsideDeletedDir(t *testing.T) {
	repo := t.TempDir()
	assetsDir := filepath.Join(repo, "assets", "sprites")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(assetsDir, "hero.png")
	if err := os.Symlink("../shared/hero.png", linkPath); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Delete the entire parent directory containing the tracked symlink.
	if err := os.RemoveAll(filepath.Join(repo, "assets")); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("expected full rollback without error, got err=%v audit=%+v", err, audit)
	}
	if !audit.PolicyViolation || len(audit.UnrestoredPaths) != 0 {
		t.Fatalf("expected PolicyViolation=true and UnrestoredPaths empty, got %+v", audit)
	}
	if gotTarget, err := os.Readlink(linkPath); err != nil || gotTarget != "../shared/hero.png" {
		t.Fatalf("expected symlink %q restored to ../shared/hero.png, got target=%q err=%v", linkPath, gotTarget, err)
	}
}

func TestEnforceWritePolicyRejectsMalformedDeniedGlob(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, []string{"[unclosed"})
	if err == nil {
		t.Fatalf("expected EnforceWritePolicy to reject malformed denied glob")
	}
	if audit == nil || !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true on malformed denied glob, got %+v", audit)
	}
}

func TestDeriveLandlockRWDirsWithDeniedExcludesEnclosingDirAndLeadingWildcard(t *testing.T) {
	repo := t.TempDir()
	for _, rel := range []string{"docs/secret", "docs/public", "src"} {
		if err := os.MkdirAll(filepath.Join(repo, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Enclosing dir `docs` overlaps `docs/secret/**` and must not be granted RW.
	dirs := DeriveLandlockRWDirsWithDenied(repo, []string{"docs/**"}, []string{"docs/secret/**"})
	if len(dirs) != 0 {
		t.Fatalf("expected enclosing dir with denied descendant to be excluded, got %v", dirs)
	}
	// Leading wildcard must never widen to repoRoot when deniedGlobs are active.
	dirs = DeriveLandlockRWDirsWithDenied(repo, []string{"**/*.md"}, []string{"docs/secret/**"})
	if len(dirs) != 0 {
		t.Fatalf("expected leading wildcard with deniedGlobs to fail closed, got %v", dirs)
	}
	// Non-overlapping concrete dirs must remain RW.
	dirs = DeriveLandlockRWDirsWithDenied(repo, []string{"docs/public/**", "src/**"}, []string{"docs/secret/**"})
	if len(dirs) != 2 {
		t.Fatalf("expected 2 non-overlapping RW dirs, got %v", dirs)
	}
	realRepo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		realRepo = repo
	}
	if dirs[0] != filepath.Join(realRepo, "docs", "public") || dirs[1] != filepath.Join(realRepo, "src") {
		t.Fatalf("unexpected non-overlapping RW dirs: %v", dirs)
	}
}

func TestEnforceWritePolicySkippedDirDeniedSubtreeAndUnreadableGitDir(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "vendor", "secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(repo, "vendor", "secret", "key.txt")
	if err := os.WriteFile(secretFile, []byte("orig"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if err := os.WriteFile(secretFile, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	audit, enforceErr := EnforceWritePolicy(snap, repo, []string{"vendor/**"}, []string{"vendor/secret/**"})
	if enforceErr == nil || audit == nil || !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation and fail-closed error for denied subtree under skipped dir, got err=%v audit=%+v", enforceErr, audit)
	}

	// Baseline capture must fail closed when a .git subdirectory is unreadable (non-root).
	if os.Geteuid() == 0 {
		return
	}
	gitRepo := t.TempDir()
	hooksDir := filepath.Join(gitRepo, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hooksDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(hooksDir, 0o755)
	})
	if _, err := CaptureWorkspaceSnapshot(gitRepo); err == nil {
		t.Fatalf("expected CaptureWorkspaceSnapshot to fail closed on unreadable .git/hooks")
	}
}

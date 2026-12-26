package workspace

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestOpenSafeOSRootUnderBase_RejectsAncestorSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	base := t.TempDir()
	outside := t.TempDir()
	orgDir := filepath.Join(outside, "org")
	repoDir := filepath.Join(orgDir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir outside repo: %v", err)
	}
	// Replace <base>/github.com with a symlink pointing outside base.
	if err := os.Symlink(outside, filepath.Join(base, "github.com")); err != nil {
		t.Fatalf("symlink ancestor: %v", err)
	}

	target := filepath.Join(base, "github.com", "org", "repo")
	if root, err := security.OpenSafeOSRootUnderBase(base, target); err == nil {
		_ = root.Close()
		t.Fatalf("expected OpenSafeOSRootUnderBase to reject ancestor symlink")
	}
}

func TestSafeRootFromOSRoot_RemainsPinnedAfterRenameAndSymlinkSwap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	base := t.TempDir()
	repo := filepath.Join(base, "github.com", "org", "repo")
	outside := t.TempDir()
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatalf("write inside: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o644); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	pinned, err := security.OpenSafeOSRootUnderBase(base, repo)
	if err != nil {
		t.Fatalf("OpenSafeOSRootUnderBase: %v", err)
	}
	defer func() { _ = pinned.Close() }()

	safeRoot, err := security.SafeRootFromOSRoot(pinned, repo)
	if err != nil {
		t.Fatalf("SafeRootFromOSRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()

	// Swap repo path to point outside after pinning.
	moved := filepath.Join(base, "github.com", "org", "repo-moved")
	if err := os.Rename(repo, moved); err != nil {
		t.Fatalf("rename repo: %v", err)
	}
	if err := os.Symlink(outside, repo); err != nil {
		t.Fatalf("symlink swapped repo: %v", err)
	}

	f, err := security.OpenReadOnlyInRoot(safeRoot, "ok.txt", security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
	if err != nil {
		t.Fatalf("expected pinned SafeRoot to still open inside file: %v", err)
	}
	_ = f.Close()

	if fOut, err := security.OpenReadOnlyInRoot(safeRoot, "secret.txt", security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	}); err == nil {
		_ = fOut.Close()
		t.Fatalf("expected pinned SafeRoot not to follow swapped path to outside secret.txt")
	}
}

func TestListDir_SkipsGitAtNonRepoDepth(t *testing.T) {
	ws := t.TempDir()
	// Create <ws>/.git/config and <ws>/github.com/.git/config (neither is inside a 3-segment repo).
	for _, rel := range []string{".git", filepath.Join("github.com", ".git")} {
		dir := filepath.Join(ws, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config"), []byte("[core]\n"), 0o644); err != nil {
			t.Fatalf("write config %s: %v", dir, err)
		}
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	for _, target := range []string{".git", "github.com/.git"} {
		res, err := svc.ListDir(target, 2, true, 100)
		if err != nil {
			t.Fatalf("ListDir(%q): %v", target, err)
		}
		if len(res.Entries) != 0 {
			t.Fatalf("ListDir(%q) leaked .git entries: %+v", target, res.Entries)
		}
	}
}

func TestGitStatus_SeparatesStderrAndRejectsTruncatedStdout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell shim test runs on unix")
	}
	ws := t.TempDir()
	repo := filepath.Join(ws, "github.com", "org", "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir repo/.git: %v", err)
	}
	binDir := t.TempDir()
	gitShim := filepath.Join(binDir, "git")
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)

	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	// 1. Stderr warning must not pollute Entries or flip Clean to false.
	warnScript := "#!/bin/sh\necho 'warning: simulated git stderr warning' >&2\nprintf '# branch.head main\\n'\n"
	if err := os.WriteFile(gitShim, []byte(warnScript), 0o755); err != nil {
		t.Fatalf("write warn shim: %v", err)
	}
	res, err := svc.GitStatus(context.Background(), "github.com/org/repo")
	if err != nil {
		t.Fatalf("GitStatus with stderr warning failed: %v", err)
	}
	if res.Branch != "main" || !res.Clean || len(res.Entries) != 0 {
		t.Fatalf("expected clean main status without stderr pollution, got: %+v", res)
	}

	// 2. Oversized stdout (>4 MiB) must fail loudly instead of silently truncating.
	bigScript := "#!/bin/sh\nprintf '# branch.head main\\n'\nyes '1 .M N... 100644 100644 100644 0000 0000 file.txt' | head -c 4300000\n"
	if err := os.WriteFile(gitShim, []byte(bigScript), 0o755); err != nil {
		t.Fatalf("write big shim: %v", err)
	}
	if _, err := svc.GitStatus(context.Background(), "github.com/org/repo"); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected truncation error for oversized git status output, got: %v", err)
	}
}

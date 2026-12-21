package subagent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestR14_EnsureSafeReviewWorktreeBaseRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	wsRoot := t.TempDir()
	extDir := t.TempDir()
	linkPath := filepath.Join(wsRoot, ReviewWorktreeDirName)
	if err := os.Symlink(extDir, linkPath); err != nil {
		t.Fatalf("symlink review base: %v", err)
	}

	if _, err := ensureSafeReviewWorktreeBase(wsRoot, ReviewWorktreeDirName); err == nil {
		t.Fatal("expected ensureSafeReviewWorktreeBase to reject symlinked .workspace-mcp-review")
	}

	// Removing the symlink and letting ensureSafeReviewWorktreeBase create a real dir must succeed.
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	got, err := ensureSafeReviewWorktreeBase(wsRoot, ReviewWorktreeDirName)
	if err != nil {
		t.Fatalf("ensureSafeReviewWorktreeBase real dir: %v", err)
	}
	if filepath.Clean(got) != filepath.Clean(linkPath) {
		t.Fatalf("unexpected review base path: got %q, want %q", got, linkPath)
	}
}

func TestR14_BuildScopedDockerRepoMountsOverlaysNestedProtectedDirs(t *testing.T) {
	repoRoot := t.TempDir()
	// Create top-level .git and nested .git dir, nested .git file (submodule), and nested node_modules.
	dirs := []string{
		filepath.Join(repoRoot, ".git"),
		filepath.Join(repoRoot, "sub", ".git"),
		filepath.Join(repoRoot, "sub", "node_modules"),
		filepath.Join(repoRoot, "pkg"),
		filepath.Join(repoRoot, "vendor", "mod", ".git"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	nestedGitFile := filepath.Join(repoRoot, "pkg", ".git")
	if err := os.WriteFile(nestedGitFile, []byte("gitdir: ../.git/modules/pkg\n"), 0o644); err != nil {
		t.Fatalf("write pkg/.git: %v", err)
	}

	hasMount := func(args []string, mountSpec string) bool {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-v" && args[i+1] == mountSpec {
				return true
			}
		}
		return false
	}

	// Case 1: wildcard writable root ("**") must overlay all top-level and nested .git dirs/files as :ro.
	argsRootRW := buildScopedDockerRepoMountsWithDenied(repoRoot, []string{"**"}, nil)
	wantRO := []string{
		filepath.Join(repoRoot, ".git"),
		filepath.Join(repoRoot, "sub", ".git"),
		filepath.Join(repoRoot, "pkg", ".git"),
		filepath.Join(repoRoot, "vendor", "mod", ".git"),
	}
	for _, p := range wantRO {
		cp := filepath.Clean(p)
		if !hasMount(argsRootRW, cp+":"+cp+":ro") {
			t.Errorf("rootWritable(**): expected :ro overlay for %q, got args: %s", cp, strings.Join(argsRootRW, " "))
		}
	}

	// Case 2: root-writable non-wildcard globs must also overlay non-writable nested node_modules as :ro.
	argsRootGo := buildScopedDockerRepoMountsWithDenied(repoRoot, []string{"*.go", "sub/*.go"}, nil)
	nestedNodeModules := filepath.Clean(filepath.Join(repoRoot, "sub", "node_modules"))
	if !hasMount(argsRootGo, nestedNodeModules+":"+nestedNodeModules+":ro") {
		t.Errorf("rootWritable(*.go): expected :ro overlay for nested %q, got args: %s", nestedNodeModules, strings.Join(argsRootGo, " "))
	}

	// Case 3: scoped writable submount ("vendor/**") must still overlay nested vendor/mod/.git as :ro.
	argsScoped := buildScopedDockerRepoMountsWithDenied(repoRoot, []string{"vendor/**"}, nil)
	vendorDir := filepath.Clean(filepath.Join(repoRoot, "vendor"))
	if !hasMount(argsScoped, vendorDir+":"+vendorDir+":rw") {
		t.Fatalf("scoped: expected vendor :rw mount, got args: %s", strings.Join(argsScoped, " "))
	}
	nestedVendorGit := filepath.Clean(filepath.Join(repoRoot, "vendor", "mod", ".git"))
	if !hasMount(argsScoped, nestedVendorGit+":"+nestedVendorGit+":ro") {
		t.Fatalf("scoped: expected :ro overlay for nested %q under writable vendor, got args: %s", nestedVendorGit, strings.Join(argsScoped, " "))
	}
}

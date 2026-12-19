package subagent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestDeriveLandlockRWDirs_NonexistentPathsFallbackToExistingAncestor(t *testing.T) {
	repoRoot := t.TempDir()
	internalDir := filepath.Join(repoRoot, "internal")
	if err := os.MkdirAll(internalDir, 0o755); err != nil {
		t.Fatalf("mkdir internal: %v", err)
	}
	// Create a symlink outside repo to ensure symlink prefixes are still rejected.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(repoRoot, "escape")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	got := DeriveLandlockRWDirs(repoRoot, []string{
		"internal/newpkg/file.go",
		"tests/**",
		"escape/newfile.go",
	})
	if !slices.Contains(got, internalDir) {
		t.Fatalf("expected existing ancestor %q in %v", internalDir, got)
	}
	if !slices.Contains(got, repoRoot) {
		t.Fatalf("expected repoRoot %q for nonexistent top-level dir in %v", repoRoot, got)
	}
	for _, d := range got {
		if d == filepath.Join(repoRoot, "escape") || d == outside {
			t.Fatalf("symlink path must never be granted: %v", got)
		}
	}
}

func TestDispatchSessionDir_IsolatesPerRepoInDirectMode(t *testing.T) {
	wsRoot := t.TempDir()
	sessRoot := t.TempDir()
	e := &Engine{
		runtime:       "direct",
		workspaceRoot: wsRoot,
		cfg:           config.SubagentConfig{SessionDir: sessRoot},
	}
	dirA := e.dispatchSessionDir(filepath.Join(wsRoot, "github.com", "org", "repo-a"))
	dirB := e.dispatchSessionDir(filepath.Join(wsRoot, "github.com", "org", "repo-b"))
	if dirA == sessRoot || dirB == sessRoot {
		t.Fatalf("direct mode must not return shared root session_dir: A=%q B=%q root=%q", dirA, dirB, sessRoot)
	}
	if dirA == dirB {
		t.Fatalf("distinct repos must get distinct session_dirs in direct mode: %q", dirA)
	}
}

func TestEnforceWritePolicy_DetectsAndRollsBackProtectedDirChmod(t *testing.T) {
	repoRoot := t.TempDir()
	protDir := filepath.Join(repoRoot, "protected")
	if err := os.MkdirAll(protDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(protDir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	snap, err := CaptureWorkspaceSnapshot(repoRoot)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if err := os.Chmod(protDir, 0o700); err != nil {
		t.Fatalf("chmod mutate: %v", err)
	}
	audit, err := EnforceWritePolicy(snap, repoRoot, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !slices.Contains(audit.ViolatedPaths, "protected") || !slices.Contains(audit.RolledBackPaths, "protected") {
		t.Fatalf("expected protected dir chmod violation and rollback, got %+v", audit)
	}
	info, err := os.Stat(protDir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("expected protected dir mode restored to 0755, got %04o", info.Mode().Perm())
	}
}

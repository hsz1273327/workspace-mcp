package subagent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestR9SnapshotAndRollbackRejectSymlinkRepoRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink root swap test on unix")
	}

	realRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(realRepo, "a.txt"), []byte("baseline\n"), 0o600); err != nil {
		t.Fatalf("write baseline: %v", err)
	}

	snap, err := CaptureWorkspaceSnapshot(realRepo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot(realRepo): %v", err)
	}

	linkRepo := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(realRepo, linkRepo); err != nil {
		t.Fatalf("symlink repo: %v", err)
	}

	if _, err := CaptureWorkspaceSnapshot(linkRepo); err == nil {
		t.Fatalf("expected CaptureWorkspaceSnapshot to reject symlinked repoRoot")
	}
	if _, err := EnforceWritePolicy(snap, linkRepo, nil, nil); err == nil {
		t.Fatalf("expected EnforceWritePolicy to reject symlinked repoRoot")
	}
}

func TestR9RollbackRestoresSymlinkViaPinnedRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink restore test on unix")
	}

	repo := t.TempDir()
	linkPath := filepath.Join(repo, "docs_link")
	if err := os.Symlink("target_a.md", linkPath); err != nil {
		t.Fatalf("create baseline symlink: %v", err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Tamper with the baseline symlink target.
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if err := os.Symlink("/etc/passwd", linkPath); err != nil {
		t.Fatalf("plant tampered symlink: %v", err)
	}

	audit, err := EnforceWritePolicy(snap, repo, nil, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation || len(audit.UnrestoredPaths) != 0 {
		t.Fatalf("expected violation rolled back cleanly, got %+v", audit)
	}
	got, err := os.Readlink(linkPath)
	if err != nil || got != "target_a.md" {
		t.Fatalf("expected restored symlink target_a.md, got %q (err=%v)", got, err)
	}
}

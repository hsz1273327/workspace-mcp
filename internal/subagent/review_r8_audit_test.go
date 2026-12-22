package subagent

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestR8EnforceWritePolicyRevertsGitObjectsChmod(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permission modes not enforced on Windows")
	}
	repo := t.TempDir()
	objectsDir := filepath.Join(repo, ".git", "objects")
	if err := os.MkdirAll(objectsDir, 0o755); err != nil {
		t.Fatalf("mkdir .git/objects: %v", err)
	}
	if err := os.Chmod(objectsDir, 0o755); err != nil {
		t.Fatalf("chmod .git/objects: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Subagent mutates .git/objects directory permission mode only.
	if err := os.Chmod(objectsDir, 0o700); err != nil {
		t.Fatalf("chmod .git/objects to 0700: %v", err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"app.go"}, nil)
	if err != nil {
		t.Fatalf("expected clean rollback of .git/objects mode, got error: %v", err)
	}
	if !audit.PolicyViolation || !slices.Contains(audit.ViolatedPaths, ".git/objects") {
		t.Fatalf("expected .git/objects violation, got audit=%+v", audit)
	}
	if !slices.Contains(audit.RolledBackPaths, ".git/objects") {
		t.Fatalf("expected .git/objects to be rolled back, got audit=%+v", audit)
	}
	if len(audit.UnrestoredPaths) != 0 {
		t.Fatalf("expected zero unrestored paths, got %v", audit.UnrestoredPaths)
	}
	info, statErr := os.Stat(objectsDir)
	if statErr != nil {
		t.Fatalf("stat .git/objects: %v", statErr)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("expected .git/objects perm 0755 after rollback, got %o", info.Mode().Perm())
	}
}

func TestR8EnforceWritePolicyGitObjectsChmodAndPlantedFileFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permission modes not enforced on Windows")
	}
	repo := t.TempDir()
	objectsDir := filepath.Join(repo, ".git", "objects")
	if err := os.MkdirAll(objectsDir, 0o755); err != nil {
		t.Fatalf("mkdir .git/objects: %v", err)
	}
	if err := os.Chmod(objectsDir, 0o755); err != nil {
		t.Fatalf("chmod .git/objects: %v", err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Subagent BOTH chmods .git/objects AND plants a file inside .git/objects.
	if err := os.WriteFile(filepath.Join(objectsDir, "planted"), []byte("evil"), 0o644); err != nil {
		t.Fatalf("write planted: %v", err)
	}
	if err := os.Chmod(objectsDir, 0o700); err != nil {
		t.Fatalf("chmod .git/objects: %v", err)
	}

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err == nil {
		t.Fatalf("expected EnforceWritePolicy to fail closed when a file is planted under .git/objects")
	}
	if !slices.Contains(audit.UnrestoredPaths, ".git/objects") {
		t.Fatalf("expected .git/objects in UnrestoredPaths despite mode rollback, got audit=%+v", audit)
	}
	info, statErr := os.Stat(objectsDir)
	if statErr != nil {
		t.Fatalf("stat .git/objects: %v", statErr)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("expected .git/objects perm 0755 to be restored, got %o", info.Mode().Perm())
	}
}

func TestR8EmergencyRecoveryRestoresGitObjectsModeAndFlagsPlantedEntries(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root Unix to trigger chmod-000 snapshot error")
	}
	repo := t.TempDir()
	objectsInfoDir := filepath.Join(repo, ".git", "objects", "info")
	if err := os.MkdirAll(objectsInfoDir, 0o755); err != nil {
		t.Fatalf("mkdir .git/objects/info: %v", err)
	}
	objectsDir := filepath.Join(repo, ".git", "objects")
	if err := os.Chmod(objectsDir, 0o755); err != nil {
		t.Fatalf("chmod .git/objects: %v", err)
	}
	lockedFile := filepath.Join(repo, "locked.txt")
	if err := os.WriteFile(lockedFile, []byte("baseline"), 0o644); err != nil {
		t.Fatalf("write locked.txt: %v", err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Plant a rogue object, plant .git/objects/info/alternates, chmod .git/objects,
	// and chmod locked.txt to 0000 to force post-run snapshot failure into emergency recovery.
	if err := os.WriteFile(filepath.Join(objectsDir, "rogue-obj"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write rogue-obj: %v", err)
	}
	altPath := filepath.Join(objectsInfoDir, "alternates")
	if err := os.WriteFile(altPath, []byte("/evil/objects\n"), 0o644); err != nil {
		t.Fatalf("write alternates: %v", err)
	}
	if err := os.Chmod(objectsDir, 0o700); err != nil {
		t.Fatalf("chmod .git/objects: %v", err)
	}
	if err := os.Chmod(lockedFile, 0o000); err != nil {
		t.Fatalf("chmod locked.txt: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(lockedFile, 0o644)
		_ = os.Chmod(objectsDir, 0o755)
	})

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err == nil {
		t.Fatalf("expected snapshot error during EnforceWritePolicy")
	}
	info, statErr := os.Stat(objectsDir)
	if statErr != nil {
		t.Fatalf("stat .git/objects: %v", statErr)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("expected emergency recovery to restore .git/objects mode to 0755, got %o", info.Mode().Perm())
	}
	if _, altErr := os.Lstat(altPath); !os.IsNotExist(altErr) {
		t.Fatalf("expected emergency recovery to remove planted alternates, err=%v", altErr)
	}
	if !slices.Contains(audit.ViolatedPaths, ".git/objects") {
		t.Fatalf("expected .git/objects in ViolatedPaths during emergency recovery, got %+v", audit)
	}
	if !slices.Contains(audit.UnrestoredPaths, ".git/objects") {
		t.Fatalf("expected .git/objects in UnrestoredPaths during emergency recovery, got %+v", audit)
	}
}

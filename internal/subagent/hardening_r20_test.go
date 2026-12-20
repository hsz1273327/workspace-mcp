//go:build unix

package subagent

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestEnforceWritePolicyRejectsNestedGitInsidePermittedSkippedDirR20(t *testing.T) {
	repo := t.TempDir()
	vendorGit := filepath.Join(repo, "vendor", ".git")
	if err := os.MkdirAll(vendorGit, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(vendorGit, "config")
	if err := os.WriteFile(cfgPath, []byte("[core]\n\tbare = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "vendor", "lib.go"), []byte("package vendor\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Modify nested vendor/.git/config while vendor/** is writable.
	if err := os.WriteFile(cfgPath, []byte("[core]\n\tfsmonitor = evil.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit, enforceErr := EnforceWritePolicy(snap, repo, []string{"vendor/**"}, nil)
	if enforceErr == nil {
		t.Fatal("expected fail-closed error for modified vendor/.git/config")
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true, got %+v", audit)
	}
	if !slices.Contains(audit.ViolatedPaths, "vendor/.git") {
		t.Fatalf("expected vendor/.git in ViolatedPaths, got %v", audit.ViolatedPaths)
	}
	if !slices.Contains(audit.UnrestoredPaths, "vendor/.git") {
		t.Fatalf("expected vendor/.git in UnrestoredPaths, got %v", audit.UnrestoredPaths)
	}
}

func TestEnforceWritePolicyRollsBackCreatedNestedGitInsidePermittedSkippedDirR20(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "vendor", "lib.go"), []byte("package vendor\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	newGit := filepath.Join(repo, "vendor", ".git")
	if err := os.MkdirAll(newGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newGit, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit, enforceErr := EnforceWritePolicy(snap, repo, []string{"vendor/**"}, nil)
	if enforceErr != nil {
		t.Fatalf("expected newly created vendor/.git to be rolled back cleanly, got: %v", enforceErr)
	}
	if !audit.PolicyViolation || !slices.Contains(audit.ViolatedPaths, "vendor/.git") {
		t.Fatalf("expected PolicyViolation on vendor/.git, got %+v", audit)
	}
	if _, statErr := os.Stat(newGit); !os.IsNotExist(statErr) {
		t.Fatalf("expected created vendor/.git to be removed, statErr=%v", statErr)
	}
}

func TestEnforceWritePolicyRejectsDeletedBaselineNonRegularFileR20(t *testing.T) {
	repo := t.TempDir()
	fifoPath := filepath.Join(repo, "existing.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if _, ok := snap.other["existing.fifo"]; !ok {
		t.Fatal("expected existing.fifo in snap.other")
	}

	if err := os.Remove(fifoPath); err != nil {
		t.Fatalf("remove fifo: %v", err)
	}

	audit, enforceErr := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if enforceErr == nil {
		t.Fatal("expected fail-closed error when baseline FIFO outside writable_paths is deleted")
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true, got %+v", audit)
	}
	if !slices.Contains(audit.ViolatedPaths, "existing.fifo") {
		t.Fatalf("expected existing.fifo in ViolatedPaths, got %v", audit.ViolatedPaths)
	}
	if !slices.Contains(audit.UnrestoredPaths, "existing.fifo") {
		t.Fatalf("expected existing.fifo in UnrestoredPaths, got %v", audit.UnrestoredPaths)
	}
}

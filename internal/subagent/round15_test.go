package subagent

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEnforceWritePolicyDetectsAndRollsBackSpecialModeBits(t *testing.T) {
	repoRoot := t.TempDir()

	protectedFile := filepath.Join(repoRoot, "protected.sh")
	if err := os.WriteFile(protectedFile, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(protectedFile, 0o755); err != nil {
		t.Fatal(err)
	}

	protectedDir := filepath.Join(repoRoot, "protected_dir")
	if err := os.Mkdir(protectedDir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(protectedDir, 0o775); err != nil {
		t.Fatal(err)
	}

	skippedSub := filepath.Join(repoRoot, "node_modules", "pkg")
	if err := os.MkdirAll(skippedSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(skippedSub, 0o755); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repoRoot)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Escalate special permission bits without modifying file contents or basic rwx bits.
	if err := os.Chmod(protectedFile, 0o755|fs.ModeSetuid); err != nil {
		t.Fatalf("chmod setuid on file: %v", err)
	}
	if err := os.Chmod(protectedDir, 0o775|fs.ModeSticky); err != nil {
		t.Fatalf("chmod sticky on dir: %v", err)
	}

	audit, err := EnforceWritePolicy(snap, repoRoot, []string{"allowed/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v", err)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true for special mode bit escalation, got %+v", audit)
	}
	for _, want := range []string{"protected.sh", "protected_dir"} {
		if !slices.Contains(audit.ViolatedPaths, want) {
			t.Errorf("expected %q in ViolatedPaths, got %v", want, audit.ViolatedPaths)
		}
		if !slices.Contains(audit.RolledBackPaths, want) {
			t.Errorf("expected %q in RolledBackPaths, got %v", want, audit.RolledBackPaths)
		}
	}

	fi, err := os.Stat(protectedFile)
	if err != nil {
		t.Fatalf("stat protected.sh: %v", err)
	}
	if got := normalizeSnapshotMode(fi.Mode()); got != 0o755 {
		t.Fatalf("expected protected.sh mode restored to 0755, got %v (%#o)", got, got)
	}

	di, err := os.Stat(protectedDir)
	if err != nil {
		t.Fatalf("stat protected_dir: %v", err)
	}
	if got := normalizeSnapshotMode(di.Mode()); got != 0o775 {
		t.Fatalf("expected protected_dir mode restored to 0775, got %v (%#o)", got, got)
	}

	// Also verify skipped-dir digest catches special mode bit changes on subdirectories.
	if err := os.Chmod(skippedSub, 0o755|fs.ModeSticky); err != nil {
		t.Fatalf("chmod sticky on skipped subdir: %v", err)
	}
	audit2, err := EnforceWritePolicy(snap, repoRoot, []string{"allowed/**"}, nil)
	if err == nil {
		t.Fatalf("expected incomplete rollback error for mutated skipped dir node_modules, got audit=%+v", audit2)
	}
	if audit2 == nil || !audit2.PolicyViolation || !slices.Contains(audit2.ViolatedPaths, "node_modules") {
		t.Fatalf("expected node_modules in ViolatedPaths, got %+v", audit2)
	}
}

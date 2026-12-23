package subagent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEnforceWritePolicy_UncapturedFileReplacedBySymlinkFailsClosed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "protected.bin")
	if err := os.WriteFile(target, []byte("original-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := captureWorkspaceSnapshot(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an uncaptured baseline regular file (e.g. >5 MiB or snapshot budget exhausted).
	entry := snap.files["protected.bin"]
	entry.captured = false
	entry.data = nil
	snap.files["protected.bin"] = entry

	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", target); err != nil {
		t.Fatal(err)
	}

	audit, enforceErr := EnforceWritePolicy(snap, dir, []string{"src/**"}, nil)
	if enforceErr == nil {
		t.Fatalf("expected error for unrestored uncaptured baseline file replaced by symlink, got nil (audit=%+v)", audit)
	}
	if !slices.Contains(audit.UnrestoredPaths, "protected.bin") {
		t.Fatalf("expected protected.bin in UnrestoredPaths, got %+v", audit)
	}
	if slices.Contains(audit.RolledBackPaths, "protected.bin") {
		t.Fatalf("expected protected.bin NOT in RolledBackPaths, got %+v", audit)
	}
}

func TestEnforceWritePolicy_RestoresFileInsideReadOnlyDir(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "docs")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(sub, "README.md")
	if err := os.WriteFile(protected, []byte("orig"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := captureWorkspaceSnapshot(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	// Mutate protected file and chmod parent directory read-only.
	if err := os.WriteFile(protected, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })

	audit, enforceErr := EnforceWritePolicy(snap, dir, []string{"src/**"}, nil)
	if enforceErr != nil {
		t.Fatalf("expected clean rollback, got err=%v audit=%+v", enforceErr, audit)
	}
	got, err := os.ReadFile(protected)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "orig" {
		t.Fatalf("expected restored content %q, got %q", "orig", string(got))
	}
	info, err := os.Stat(sub)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("expected restored dir mode 0755, got %04o", info.Mode().Perm())
	}
}

func TestEnforceWritePolicy_PreservesUnchangedReadOnlySubdirAndPermittedReadOnlyDir(t *testing.T) {
	dir := t.TempDir()
	roDir := filepath.Join(dir, "readonly")
	if err := os.Mkdir(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

	allowedDir := filepath.Join(dir, "allowed")
	if err := os.Mkdir(allowedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(allowedDir, 0o755) })

	snap, err := captureWorkspaceSnapshot(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	// Intentionally chmod permitted directory to read-only during run.
	if err := os.Chmod(allowedDir, 0o555); err != nil {
		t.Fatal(err)
	}

	audit, enforceErr := EnforceWritePolicy(snap, dir, []string{"allowed", "allowed/**"}, nil)
	if enforceErr != nil {
		t.Fatalf("expected clean enforce, got err=%v audit=%+v", enforceErr, audit)
	}
	if audit.PolicyViolation {
		t.Fatalf("expected no policy violation, got %+v", audit)
	}
	roInfo, err := os.Stat(roDir)
	if err != nil {
		t.Fatal(err)
	}
	if roInfo.Mode().Perm() != 0o555 {
		t.Fatalf("expected unchanged read-only dir mode 0555 preserved, got %04o", roInfo.Mode().Perm())
	}
	allowedInfo, err := os.Stat(allowedDir)
	if err != nil {
		t.Fatal(err)
	}
	if allowedInfo.Mode().Perm() != 0o555 {
		t.Fatalf("expected permitted dir mode 0555 preserved, got %04o", allowedInfo.Mode().Perm())
	}
}

package subagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRound30_HashSkippedDirTreeFailsClosedOnBudget(t *testing.T) {
	repo := t.TempDir()
	vendorDir := filepath.Join(repo, "vendor")
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendorDir, "a.txt"), []byte("1234567890"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendorDir, "b.txt"), []byte("abcdefghij"), 0o644); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// Within budget succeeds.
	if _, err := hashSkippedDirTree(root, repo, "vendor", nil); err != nil {
		t.Fatalf("expected hashSkippedDirTree within budget to succeed, got: %v", err)
	}

	// Exceeding file count budget fails closed.
	origFiles := maxSkippedDirContentFiles
	maxSkippedDirContentFiles = 1
	t.Cleanup(func() { maxSkippedDirContentFiles = origFiles })
	if _, err := hashSkippedDirTree(root, repo, "vendor", nil); err == nil || !strings.Contains(err.Error(), "snapshot budget") {
		t.Fatalf("expected file-count budget error, got: %v", err)
	}
	maxSkippedDirContentFiles = origFiles

	// Exceeding byte budget fails closed.
	origBytes := maxSkippedDirContentBytes
	maxSkippedDirContentBytes = 15
	t.Cleanup(func() { maxSkippedDirContentBytes = origBytes })
	if _, err := hashSkippedDirTree(root, repo, "vendor", nil); err == nil || !strings.Contains(err.Error(), "snapshot budget") {
		t.Fatalf("expected byte budget error, got: %v", err)
	}
	maxSkippedDirContentBytes = origBytes

	// Aggregate budget is shared across multiple skipped directories.
	nodeMods := filepath.Join(repo, "node_modules")
	if err := os.MkdirAll(nodeMods, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeMods, "c.txt"), []byte("1234567890"), 0o644); err != nil {
		t.Fatal(err)
	}
	maxSkippedDirContentFiles = 2
	if _, err := CaptureWorkspaceSnapshot(repo); err == nil || !strings.Contains(err.Error(), "snapshot budget") {
		t.Fatalf("expected aggregate skipped-dir budget error across vendor+node_modules, got: %v", err)
	}
}

package subagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureRegularFile_ExhaustedHashBudgetZeroByteFileFailsClosed_R20(t *testing.T) {
	origTotal := maxSnapshotHashTotalBytes
	maxSnapshotHashTotalBytes = 10
	t.Cleanup(func() { maxSnapshotHashTotalBytes = origTotal })

	root := t.TempDir()
	// a.txt consumes the entire 10-byte aggregate hash budget; b.txt is 0 bytes.
	// Previously, *hashedBytes + 0 <= 10 allowed b.txt into ReadFileInRoot with MaxBytes == 0 (unbounded).
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("0123456789"), 0o600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), nil, 0o600); err != nil {
		t.Fatalf("write b.txt: %v", err)
	}

	_, err := captureWorkspaceSnapshot(root, true)
	if err == nil {
		t.Fatal("expected captureWorkspaceSnapshot to fail closed when aggregate hash budget is exhausted before a 0-byte file")
	}
	if !strings.Contains(err.Error(), "exceeds role-policy snapshot hash budget") {
		t.Fatalf("unexpected error: %v", err)
	}
}

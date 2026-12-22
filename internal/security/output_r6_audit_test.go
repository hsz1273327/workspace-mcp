//go:build unix

package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestR6OpenSafeOSRootDetectsTOCTOUSymlinkSwap verifies that if task_log_dir is swapped
// to a symlink between OpenSafeRoot (O_NOFOLLOW) and os.OpenRoot, OpenSafeOSRoot detects
// the Dev/Ino mismatch and fails closed without writing to the symlink target.
func TestR6OpenSafeOSRootDetectsTOCTOUSymlinkSwap(t *testing.T) {
	base := t.TempDir()
	logDir := filepath.Join(base, "logs")
	movedDir := filepath.Join(base, "logs_moved")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatalf("mkdir logDir: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}

	prevHook := afterSafeRootOpenHook
	t.Cleanup(func() { afterSafeRootOpenHook = prevHook })
	swapped := false
	afterSafeRootOpenHook = func() {
		if swapped {
			return
		}
		swapped = true
		if err := os.Rename(logDir, movedDir); err != nil {
			t.Errorf("rename logDir: %v", err)
			return
		}
		if err := os.Symlink(outsideDir, logDir); err != nil {
			t.Errorf("symlink logDir: %v", err)
		}
	}

	_, err := writeTaskLogFileAtomic(logDir, "r6-toctou.log", []byte("sensitive"))
	if err == nil || !strings.Contains(err.Error(), "changed during open") {
		t.Fatalf("expected TOCTOU swap error containing 'changed during open', got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "r6-toctou.log")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no log file written to outsideDir, statErr=%v", statErr)
	}

	// Restore hook and verify normal writes to a real directory still succeed.
	afterSafeRootOpenHook = nil
	cleanDir := filepath.Join(base, "clean_logs")
	writtenPath, err := writeTaskLogFileAtomic(cleanDir, "ok.log", []byte("hello"))
	if err != nil {
		t.Fatalf("expected normal writeTaskLogFileAtomic to succeed, got: %v", err)
	}
	data, err := os.ReadFile(writtenPath)
	if err != nil || string(data) != "hello" {
		t.Fatalf("unexpected written log content: data=%q err=%v", string(data), err)
	}
}

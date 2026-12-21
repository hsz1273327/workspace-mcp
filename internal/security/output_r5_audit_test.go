package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOutputProcessor_RefusesSymlinkTargetsAndSymlinkLogDir(t *testing.T) {
	logDir := t.TempDir()
	victimDir := t.TempDir()
	victimPath := filepath.Join(victimDir, "victim.txt")
	const originalContent = "untouched-secret-content"
	if err := os.WriteFile(victimPath, []byte(originalContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Pre-planted symlink at Process() target must be rejected without touching victim.
	processLink := filepath.Join(logDir, "sync-1.log")
	if err := os.Symlink(victimPath, processLink); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	proc := NewOutputProcessor(logDir, 8, nil)
	if _, _, _, err := proc.Process("sync-1", []byte("0123456789abcdef-overflow")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected Process to refuse symlink log target, got: %v", err)
	}
	gotVictim, err := os.ReadFile(victimPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotVictim) != originalContent {
		t.Fatalf("victim file was modified via Process symlink: got %q", string(gotVictim))
	}

	// 2. Pre-planted symlink at OpenTaskLog() target must be rejected without truncating victim.
	streamLink := filepath.Join(logDir, "bg-1.log")
	if err := os.Symlink(victimPath, streamLink); err != nil {
		t.Fatal(err)
	}
	if f, _, err := proc.OpenTaskLog("bg-1"); err == nil || !strings.Contains(err.Error(), "symlink") {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected OpenTaskLog to refuse symlink log target, got: %v", err)
	}
	gotVictim, err = os.ReadFile(victimPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotVictim) != originalContent {
		t.Fatalf("victim file was modified via OpenTaskLog symlink: got %q", string(gotVictim))
	}

	// 3. Symlinked logDir itself must be rejected.
	symlinkLogDir := filepath.Join(t.TempDir(), "log-link")
	if err := os.Symlink(victimDir, symlinkLogDir); err != nil {
		t.Fatal(err)
	}
	symlinkProc := NewOutputProcessor(symlinkLogDir, 8, nil)
	if f, _, err := symlinkProc.OpenTaskLog("bg-2"); err == nil {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected OpenTaskLog to refuse symlinked logDir")
	}
	if _, _, _, err := symlinkProc.Process("sync-2", []byte("0123456789abcdef-overflow")); err == nil {
		t.Fatalf("expected Process to refuse symlinked logDir")
	}

	// 4. Normal regular file creation and replacement still succeeds.
	f, logPath, err := proc.OpenTaskLog("bg-ok")
	if err != nil {
		t.Fatalf("OpenTaskLog regular file failed: %v", err)
	}
	if _, err := f.WriteString("first"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	f2, logPath2, err := proc.OpenTaskLog("bg-ok")
	if err != nil {
		t.Fatalf("OpenTaskLog replacing regular file failed: %v", err)
	}
	if _, err := f2.WriteString("second"); err != nil {
		_ = f2.Close()
		t.Fatal(err)
	}
	_ = f2.Close()
	if logPath != logPath2 {
		t.Fatalf("expected same logPath on replacement: %q vs %q", logPath, logPath2)
	}
}

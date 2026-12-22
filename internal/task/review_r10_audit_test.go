package task

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestLockedBuffer_SpillWriteErrorPropagatedAndCleanedUp(t *testing.T) {
	logDir := t.TempDir()
	mgr := &Manager{
		output:         security.NewOutputProcessor(logDir, 64, nil),
		activeSyncLogs: make(map[string]struct{}),
	}

	t.Run("spillFn_error_surfaces_in_finalizeSyncOutput", func(t *testing.T) {
		sentinel := errors.New("disk full on spill")
		buf := newLockedBuffer(8, nil)
		buf.onSpill = func() (*os.File, string, error) {
			return nil, "", sentinel
		}
		_, _ = buf.Write([]byte("0123456789abcdef"))
		if !errors.Is(buf.LogWriteErr(), sentinel) {
			t.Fatalf("expected LogWriteErr to wrap sentinel, got %v", buf.LogWriteErr())
		}
		_, truncated, logPath, err := mgr.finalizeSyncOutput("sync-spill-err", buf)
		if err == nil || !errors.Is(err, sentinel) {
			t.Fatalf("expected finalizeSyncOutput error wrapping sentinel, got %v", err)
		}
		if !truncated {
			t.Fatalf("expected truncated=true")
		}
		if logPath != "" {
			t.Fatalf("expected empty logPath on spill failure, got %q", logPath)
		}
	})

	t.Run("subsequent_write_error_removes_partial_log_file", func(t *testing.T) {
		var spilledPath string
		var openedFile *os.File
		buf := newLockedBuffer(8, nil)
		buf.onSpill = func() (*os.File, string, error) {
			p := filepath.Join(logDir, "partial-sync.log")
			f, err := os.Create(p)
			if err != nil {
				return nil, "", err
			}
			spilledPath = p
			openedFile = f
			mgr.activeSyncLogs[p] = struct{}{}
			return f, p, nil
		}
		_, _ = buf.Write([]byte("0123456789")) // triggers spill
		if openedFile == nil {
			t.Fatalf("expected spillFn to open log file")
		}
		// Force subsequent writes to the spilled file to fail.
		_ = openedFile.Close()
		_, _ = buf.Write([]byte("more output after close"))

		if buf.LogWriteErr() == nil {
			t.Fatalf("expected non-nil LogWriteErr after write to closed log file")
		}
		_, _, logPath, err := mgr.finalizeSyncOutput("sync-write-err", buf)
		if err == nil {
			t.Fatalf("expected finalizeSyncOutput to return persistence error")
		}
		if logPath != "" {
			t.Fatalf("expected empty logPath on write failure, got %q", logPath)
		}
		if _, statErr := os.Stat(spilledPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected partial spilled log %q to be removed, statErr=%v", spilledPath, statErr)
		}
	})
}

func TestNewLockedBufferWithRedactor_ZeroMaxSecretLenFallsBack(t *testing.T) {
	secret := "SUPER_SECRET_TOKEN_12345"
	redact := func(b []byte) []byte {
		return bytes.ReplaceAll(b, []byte(secret), []byte("[REDACTED]"))
	}
	buf := newLockedBufferWithRedactor(1024, nil, redact, 0)
	// Split secret across two Write calls to ensure overlap buffering works.
	_, _ = buf.Write([]byte("prefix " + secret[:10]))
	_, _ = buf.Write([]byte(secret[10:] + " suffix"))
	_ = buf.Close()
	out := string(buf.Bytes())
	if strings.Contains(out, secret) {
		t.Fatalf("expected secret to be redacted when maxSecretLen=0, got %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redacted marker in output, got %q", out)
	}
}

func TestParseOptionalTimeoutSec_TaskPackage(t *testing.T) {
	if d, err := parseOptionalTimeoutSec("timeout_sec", 0); err != nil || d != 0 {
		t.Fatalf("expected 0s, got (%v, %v)", d, err)
	}
	if d, err := parseOptionalTimeoutSec("timeout_sec", 45); err != nil || d != 45*time.Second {
		t.Fatalf("expected 45s, got (%v, %v)", d, err)
	}
	if _, err := parseOptionalTimeoutSec("timeout_sec", -1); err == nil {
		t.Fatalf("expected error for negative timeout_sec")
	}
	if _, err := parseOptionalTimeoutSec("timeout_sec", math.MaxInt); err == nil {
		t.Fatalf("expected error for int64-overflow timeout_sec")
	}
}

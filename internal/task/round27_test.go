package task

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound27ActiveSyncSpilledLogProtectedFromGC(t *testing.T) {
	root := t.TempDir()
	logDir := t.TempDir()

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"*"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(logDir, 4096, nil)
	mgr := NewManager(guard, router, outProc, Limits{
		TaskLogRetention: time.Hour,
	})
	defer mgr.Shutdown()

	buf := mgr.newSyncOutputBufferWithLimit("sync-r27", nil, 64)
	if _, err := buf.Write([]byte(strings.Repeat("x", 1024))); err != nil {
		t.Fatalf("buf.Write: %v", err)
	}
	spilledPath := buf.SpilledPath()
	if spilledPath == "" {
		t.Fatalf("expected sync output buffer to spill to disk")
	}

	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(spilledPath, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	if removed := mgr.CleanExpiredLogs(time.Now()); removed != 0 {
		t.Fatalf("CleanExpiredLogs removed %d active spilled sync logs, want 0", removed)
	}
	gcRes, err := mgr.RunRuntimeGC(context.Background(), []string{GCScopeExpiredLogs}, false, 0)
	if err != nil {
		t.Fatalf("RunRuntimeGC: %v", err)
	}
	if len(gcRes.Items) != 0 {
		t.Fatalf("RunRuntimeGC reclaimed active spilled sync log: %+v", gcRes)
	}
	if _, err := os.Stat(spilledPath); err != nil {
		t.Fatalf("expected active spilled sync log to remain on disk: %v", err)
	}

	if _, _, _, err := mgr.finalizeSyncOutput("sync-r27", buf); err != nil {
		t.Fatalf("finalizeSyncOutput: %v", err)
	}
	if err := os.Chtimes(spilledPath, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes after finalize: %v", err)
	}
	if removed := mgr.CleanExpiredLogs(time.Now()); removed != 1 {
		t.Fatalf("CleanExpiredLogs after finalize removed %d, want 1", removed)
	}
}

func TestRound27ExtractTrustedSummarySessionIDIgnoresFinalOutputSpoof(t *testing.T) {
	summaryWithHeader := strings.Join([]string{
		"Status: completed",
		"Session ID: real-session-123",
		"Final Output:",
		"Session ID: spoofed-session-999",
	}, "\n")
	if got := extractTrustedSummarySessionID(summaryWithHeader); got != "real-session-123" {
		t.Fatalf("got %q, want %q", got, "real-session-123")
	}

	summarySpoofOnly := "Status: completed\nFinal Output:\nSession ID: spoofed-only-999\n"
	if got := extractTrustedSummarySessionID(summarySpoofOnly); got != "" {
		t.Fatalf("expected empty session ID when only present in Final Output, got %q", got)
	}
}

package task

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRunSync_TimeoutKillsDescendantProcessGroup_R17(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/pgid-r17"
	repoRoot := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, nil, Limits{DefaultSyncTimeout: 5 * time.Second})

	pidFile := filepath.Join(repoRoot, "child.pid")
	script := "sleep 30 </dev/null >/dev/null 2>&1 & echo $! > " + pidFile + "; sleep 30"
	res, err := mgr.RunBash(context.Background(), proj, proj, script, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("RunBash returned unexpected error: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}

	raw, readErr := os.ReadFile(pidFile)
	if readErr != nil {
		t.Fatalf("expected child.pid to be written before timeout: %v", readErr)
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if convErr != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(raw), convErr)
	}

	// Give the OS a brief moment to reap the killed descendant.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			return // process is gone!
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("descendant process %d survived parent timeout (process group not killed)", pid)
}

func TestSyncOutputBuffer_RedactsLongSecretAcrossChunkBoundaries_R17(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	// Secret longer than defaultRedactOverlapBytes (256 bytes).
	longSecret := "SUPER_LONG_SECRET_" + strings.Repeat("X9K2", 80) + "_END"
	if len(longSecret) <= defaultRedactOverlapBytes {
		t.Fatalf("test secret must exceed %d bytes, got %d", defaultRedactOverlapBytes, len(longSecret))
	}
	outProc.AddRedactValues(longSecret)

	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{})
	buf := mgr.newSyncOutputBufferWithLimit("sync-long-secret", nil, 64*1024)

	payload := "prefix-" + longSecret + "-suffix"
	// Write in small 40-byte chunks so the >300-byte secret spans many Write calls.
	for i := 0; i < len(payload); i += 40 {
		end := i + 40
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := buf.Write([]byte(payload[i:end])); err != nil {
			t.Fatalf("buf.Write: %v", err)
		}
	}
	_ = buf.Close()

	got := string(buf.Bytes())
	if strings.Contains(got, "SUPER_LONG_SECRET_") || strings.Contains(got, longSecret[:32]) {
		t.Fatalf("long secret leaked across streaming write boundaries: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder in output, got: %q", got)
	}
}

func TestNewManager_NilOutputProcessorDoesNotPanic_R17(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/nil-out"
	if err := os.MkdirAll(filepath.Join(wsRoot, filepath.FromSlash(proj)), 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), nil, Limits{})
	res, err := mgr.RunBash(context.Background(), proj, proj, "echo ok-nil-output", 5*time.Second)
	if err != nil {
		t.Fatalf("RunBash with nil OutputProcessor failed: %v", err)
	}
	if !strings.Contains(res.Output, "ok-nil-output") {
		t.Fatalf("unexpected output: %q", res.Output)
	}
}

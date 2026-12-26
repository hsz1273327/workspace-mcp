package task

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestSubagentBridgeCloseUnblocksStalledPartialBody(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	dcDir := filepath.Join(repoRoot, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"golang:1.24"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, "")
	mgr := NewManager(guard, router, nil, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		DefaultBGTimeout:   time.Minute,
		MaxBGTimeout:       time.Minute,
		MaxBGTasks:         4,
	})

	bridge, err := mgr.StartSubagentDevContainerBridge(context.Background(), "github.com/acme/demo", repoRoot, repoRoot)
	if err != nil {
		t.Fatalf("StartSubagentDevContainerBridge: %v", err)
	}

	conn, err := net.Dial("unix", bridge.SocketPath())
	if err != nil {
		bridge.Close()
		t.Fatalf("dial bridge socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Write valid headers with an incomplete JSON body and stall indefinitely.
	rawReq := "POST /exec HTTP/1.1\r\n" +
		"Host: localhost\r\n" +
		"Authorization: Bearer " + bridge.Token() + "\r\n" +
		"Content-Length: 128\r\n\r\n" +
		`{"command":"echo`
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		bridge.Close()
		t.Fatalf("write partial request: %v", err)
	}

	// Give the server a moment to enter the handler's io.ReadAll(r.Body).
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	bridge.Close()
	elapsed := time.Since(start)
	if elapsed > 5*time.Second {
		t.Fatalf("bridge.Close() took too long with stalled client: %v", elapsed)
	}

	// Verify the stalled connection was forcefully closed by server.Close() fallback.
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	_, readErr := conn.Read(buf)
	if readErr == nil {
		t.Fatal("expected stalled connection to be closed after bridge.Close()")
	}
}

func TestStartExternalBGInvokesCustomCancelOnPostPrepareError(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")

	t.Run("cmd_start_failure", func(t *testing.T) {
		mgr := NewManager(guard, router, nil, Limits{
			DefaultBGTimeout: time.Minute,
			MaxBGTimeout:     time.Minute,
			MaxBGTasks:       4,
		})
		var customCanceled atomic.Int32
		var completed atomic.Int32
		_, err := mgr.StartExternalBG(ExternalBGOptions{
			IDPrefix:     "sub",
			Project:      "github.com/acme/demo",
			WorkDir:      wsRoot,
			CommandLabel: "nonexistent",
			Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
				cmd := exec.CommandContext(ctx, filepath.Join(wsRoot, "does-not-exist-binary"))
				return cmd, func() { customCanceled.Add(1) }, nil
			},
			OnComplete: func(status BGStatus) {
				if status == BGStatusFailed {
					completed.Add(1)
				}
			},
		})
		if err == nil {
			t.Fatal("expected cmd.Start error")
		}
		if got := customCanceled.Load(); got != 1 {
			t.Fatalf("expected customCancel called once on cmd.Start failure, got %d", got)
		}
		if got := completed.Load(); got != 1 {
			t.Fatalf("expected OnComplete(failed) called once, got %d", got)
		}
	})

	t.Run("log_dir_failure", func(t *testing.T) {
		blockerFile := filepath.Join(wsRoot, "not-a-dir")
		if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		out := security.NewOutputProcessor(filepath.Join(blockerFile, "sub"), 4096, nil)
		mgr := NewManager(guard, router, out, Limits{
			DefaultBGTimeout: time.Minute,
			MaxBGTimeout:     time.Minute,
			MaxBGTasks:       4,
		})
		var customCanceled atomic.Int32
		var completed atomic.Int32
		_, err := mgr.StartExternalBG(ExternalBGOptions{
			IDPrefix:     "sub",
			Project:      "github.com/acme/demo",
			WorkDir:      wsRoot,
			CommandLabel: "true",
			Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
				cmd := exec.CommandContext(ctx, "true")
				return cmd, func() { customCanceled.Add(1) }, nil
			},
			OnComplete: func(status BGStatus) {
				if status == BGStatusFailed {
					completed.Add(1)
				}
			},
		})
		if err == nil {
			t.Fatal("expected log dir creation error")
		}
		if got := customCanceled.Load(); got != 1 {
			t.Fatalf("expected customCancel called once on log dir failure, got %d", got)
		}
		if got := completed.Load(); got != 1 {
			t.Fatalf("expected OnComplete(failed) called once, got %d", got)
		}
	})
}

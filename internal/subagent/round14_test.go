package subagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestCaptureWorkspaceSnapshot_FailsClosedOnUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses file mode 0000 permissions")
	}
	repoRoot := t.TempDir()
	secretPath := filepath.Join(repoRoot, "unreadable.txt")
	if err := os.WriteFile(secretPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(secretPath, 0o600) })

	if _, err := CaptureWorkspaceSnapshot(repoRoot); err == nil {
		t.Fatal("expected CaptureWorkspaceSnapshot to fail closed on unreadable file, got nil")
	}
}

func TestEngineShutdown_CancelsActiveRuns(t *testing.T) {
	binDir := t.TempDir()
	fakePi := filepath.Join(binDir, "pi")
	if err := os.WriteFile(fakePi, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         fakePi,
		DefaultTimeout: config.Duration{Duration: 30 * time.Second},
		MaxTimeout:     config.Duration{Duration: 60 * time.Second},
	}
	eng, err := NewEngine(cfg, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	done := make(chan struct{}, 1)
	go func() {
		_, _ = eng.Run(context.Background(), RunRequest{
			WorkDir: repoRoot,
			Prompt:  "test shutdown",
			Timeout: 30 * time.Second,
		})
		done <- struct{}{}
	}()

	// Wait briefly for the fake pi process to start.
	time.Sleep(150 * time.Millisecond)

	start := time.Now()
	eng.Shutdown()
	select {
	case <-done:
		if time.Since(start) > 5*time.Second {
			t.Fatalf("expected Engine.Shutdown to cancel active run quickly, took %v", time.Since(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Engine.Run did not exit promptly after Engine.Shutdown")
	}
}

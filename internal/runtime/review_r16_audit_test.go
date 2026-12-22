//go:build unix

package runtime

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestR16_ValidateDevContainerConfigRejectsFIFOAndSymlinkWithoutBlocking(t *testing.T) {
	t.Run("fifo_config_fails_fast_without_blocking", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatalf("mkdir .devcontainer: %v", err)
		}
		fifoPath := filepath.Join(dcDir, "devcontainer.json")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}

		done := make(chan error, 1)
		go func() {
			done <- ValidateDevContainerConfig(ws)
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected FIFO devcontainer.json to be rejected")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("ValidateDevContainerConfig blocked on FIFO devcontainer.json")
		}
	})

	t.Run("in_repo_symlink_config_rejected", func(t *testing.T) {
		ws := t.TempDir()
		dcDir := filepath.Join(ws, ".devcontainer")
		if err := os.MkdirAll(dcDir, 0o755); err != nil {
			t.Fatalf("mkdir .devcontainer: %v", err)
		}
		target := filepath.Join(ws, "real.json")
		if err := os.WriteFile(target, []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if err := os.Symlink(target, filepath.Join(dcDir, "devcontainer.json")); err != nil {
			t.Fatalf("symlink devcontainer.json: %v", err)
		}
		if err := ValidateDevContainerConfig(ws); err == nil {
			t.Fatal("expected symlinked devcontainer.json to be rejected")
		}
	})
}

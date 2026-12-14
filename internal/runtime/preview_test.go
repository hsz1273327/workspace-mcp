package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateContainerPathAndDirectModeRejection(t *testing.T) {
	if got, err := validateContainerPath("/tmp/sub/../demo.mp3"); err != nil || got != "/tmp/demo.mp3" {
		t.Fatalf("unexpected cleaned container path: %q, err=%v", got, err)
	}
	for _, bad := range []string{"", "relative/path.mp3", "/", "/tmp/bad\x00.mp3"} {
		if _, err := validateContainerPath(bad); err == nil {
			t.Fatalf("expected error for invalid container path %q", bad)
		}
	}

	router := NewRouter(ModeDirect, nil, "devcontainer")
	if _, err := router.ReadContainerFile(context.Background(), "github.com/org/demo", t.TempDir(), "/tmp/demo.mp3", 1024); err == nil {
		t.Fatal("expected ReadContainerFile to reject direct-mode repositories")
	}
}

func newReadFileTestExecutor(t *testing.T, script string) *DevContainerExecutor {
	t.Helper()
	cli := filepath.Join(t.TempDir(), "fake-devcontainer")
	if err := os.WriteFile(cli, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake devcontainer CLI: %v", err)
	}
	return &DevContainerExecutor{
		cli:      cli,
		lastUsed: make(map[string]time.Time),
		wsLocks:  make(map[string]*sync.Mutex),
		nowFn:    time.Now,
		isRunningFn: func(context.Context, string) (bool, error) {
			return true, nil
		},
	}
}

func TestDevContainerExecutorReadFileEdgeCases(t *testing.T) {
	folder := t.TempDir()

	t.Run("successful bounded read", func(t *testing.T) {
		e := newReadFileTestExecutor(t, "#!/bin/sh\nprintf 'container-file-data'\n")
		data, err := e.ReadFile(context.Background(), folder, "/tmp/demo.txt", 1024)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if string(data) != "container-file-data" {
			t.Fatalf("unexpected data: %q", data)
		}
	})

	t.Run("size limit rejection", func(t *testing.T) {
		e := newReadFileTestExecutor(t, "#!/bin/sh\nprintf '0123456789ABCDEFGHIJ'\n")
		_, err := e.ReadFile(context.Background(), folder, "/tmp/demo.bin", 8)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
			t.Fatalf("expected size-limit rejection, got: %v", err)
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		e := newReadFileTestExecutor(t, "#!/bin/sh\nexec sleep 5\n")
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := e.ReadFile(ctx, folder, "/tmp/slow.bin", 1024)
		if err == nil || !strings.Contains(err.Error(), "read container file") {
			t.Fatalf("expected context cancellation error, got: %v", err)
		}
	})

	t.Run("command failure propagates stderr", func(t *testing.T) {
		e := newReadFileTestExecutor(t, "#!/bin/sh\nprintf 'boom from container' >&2\nexit 3\n")
		_, err := e.ReadFile(context.Background(), folder, "/tmp/missing.bin", 1024)
		if err == nil || !strings.Contains(err.Error(), "boom from container") {
			t.Fatalf("expected stderr to be propagated, got: %v", err)
		}
	})

	t.Run("command failure without stderr", func(t *testing.T) {
		e := newReadFileTestExecutor(t, "#!/bin/sh\nexit 7\n")
		_, err := e.ReadFile(context.Background(), folder, "/tmp/fail.bin", 1024)
		if err == nil || !strings.Contains(err.Error(), "read container file") {
			t.Fatalf("expected command failure error, got: %v", err)
		}
	})
}

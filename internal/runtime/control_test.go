package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDevContainerStatusRebuildAndStop(t *testing.T) {
	root := t.TempDir()
	repoWithDC := filepath.Join(root, "github.com", "org", "with-dc")
	repoPlain := filepath.Join(root, "github.com", "org", "plain")

	if err := os.MkdirAll(filepath.Join(repoWithDC, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoWithDC, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoPlain, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a stub devcontainer script that records its arguments to a file.
	argsLog := filepath.Join(t.TempDir(), "args.txt")
	stubCLI := filepath.Join(t.TempDir(), "fake-devcontainer")
	script := "#!/bin/sh\nprintf '%s\n' \"$@\" > \"" + argsLog + "\"\n"
	if err := os.WriteFile(stubCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	router := NewRouter(ModeAuto, nil, stubCLI)
	running := false
	stopCalls := 0
	router.devContainer.isRunningFn = func(_ context.Context, folder string) (bool, error) {
		return running && folder == repoWithDC, nil
	}
	router.devContainer.stopFn = func(_ context.Context, folder string) error {
		stopCalls++
		if folder == repoWithDC {
			running = false
		}
		return nil
	}

	// Plain repo without .devcontainer/devcontainer.json
	plainStatus, err := router.DevContainerStatus(context.Background(), "github.com/org/plain", repoPlain)
	if err != nil {
		t.Fatalf("DevContainerStatus(plain): %v", err)
	}
	if plainStatus.HasConfig || plainStatus.Running || plainStatus.Tracked {
		t.Fatalf("unexpected plain repo status: %+v", plainStatus)
	}
	if err := router.RebuildDevContainer(context.Background(), repoPlain); err == nil {
		t.Fatal("expected RebuildDevContainer to reject repo without .devcontainer/devcontainer.json")
	}

	// Rebuild repo with .devcontainer/devcontainer.json
	if err := router.RebuildDevContainer(context.Background(), repoWithDC); err != nil {
		t.Fatalf("RebuildDevContainer failed: %v", err)
	}
	rawArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read stub args: %v", err)
	}
	gotArgs := strings.Fields(string(rawArgs))
	wantArgs := []string{"up", "--remove-existing-container", "--workspace-folder", repoWithDC}
	if strings.Join(gotArgs, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Fatalf("unexpected rebuild CLI args: got %q, want %q", gotArgs, wantArgs)
	}

	running = true
	st, err := router.DevContainerStatus(context.Background(), "github.com/org/with-dc", repoWithDC)
	if err != nil {
		t.Fatalf("DevContainerStatus(with-dc): %v", err)
	}
	if !st.HasConfig || !st.Running || !st.Tracked || st.LastUsedAt == nil {
		t.Fatalf("unexpected status after rebuild: %+v", st)
	}

	// Stop running container
	stopped, err := router.StopDevContainer(context.Background(), repoWithDC)
	if err != nil {
		t.Fatalf("StopDevContainer failed: %v", err)
	}
	if !stopped || stopCalls != 1 {
		t.Fatalf("expected stopped=true and 1 stop call, got stopped=%v calls=%d", stopped, stopCalls)
	}
	if _, ok := router.devContainer.LastUsed(repoWithDC); ok {
		t.Fatal("expected stopped repo to be evicted from idle tracking")
	}

	// Second stop when already stopped should be a no-op
	stopped2, err := router.StopDevContainer(context.Background(), repoWithDC)
	if err != nil {
		t.Fatalf("second StopDevContainer failed: %v", err)
	}
	if stopped2 || stopCalls != 1 {
		t.Fatalf("expected second stop to be no-op, got stopped=%v calls=%d", stopped2, stopCalls)
	}
}

package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	if len(gotArgs) != 6 || gotArgs[0] != "up" || gotArgs[1] != "--remove-existing-container" || gotArgs[2] != "--override-config" || gotArgs[4] != "--workspace-folder" || gotArgs[5] != repoWithDC {
		t.Fatalf("unexpected rebuild CLI args: got %q", gotArgs)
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

func TestDevContainerUpIdempotentAndTimeoutGuidance(t *testing.T) {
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

	// Plain repo without .devcontainer/devcontainer.json must be rejected.
	router := NewRouter(ModeAuto, nil, "devcontainer")
	if _, err := router.UpDevContainer(context.Background(), repoPlain); err == nil {
		t.Fatal("expected UpDevContainer to reject repo without .devcontainer/devcontainer.json")
	}

	// Stub CLI for fast up & idempotent second up.
	argsLog := filepath.Join(t.TempDir(), "up-args.txt")
	stubCLI := filepath.Join(t.TempDir(), "fake-devcontainer-up")
	script := "#!/bin/sh\nprintf '%s\n' \"$@\" > \"" + argsLog + "\"\n"
	if err := os.WriteFile(stubCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	router = NewRouter(ModeAuto, nil, stubCLI)
	running := false
	router.devContainer.isRunningFn = func(_ context.Context, folder string) (bool, error) {
		return running && folder == repoWithDC, nil
	}

	started, err := router.UpDevContainer(context.Background(), repoWithDC)
	if err != nil {
		t.Fatalf("UpDevContainer failed: %v", err)
	}
	if !started {
		t.Fatal("expected started=true on cold UpDevContainer")
	}
	rawArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read up args: %v", err)
	}
	gotUpArgs := strings.Fields(string(rawArgs))
	if len(gotUpArgs) != 5 || gotUpArgs[0] != "up" || gotUpArgs[1] != "--override-config" || gotUpArgs[3] != "--workspace-folder" || gotUpArgs[4] != repoWithDC {
		t.Fatalf("unexpected up CLI args: got %q", gotUpArgs)
	}
	if _, ok := router.devContainer.LastUsed(repoWithDC); !ok {
		t.Fatal("expected UpDevContainer to track repo in lastUsed")
	}

	// Second up while already running should be idempotent (started=false).
	running = true
	started2, err := router.UpDevContainer(context.Background(), repoWithDC)
	if err != nil {
		t.Fatalf("second UpDevContainer failed: %v", err)
	}
	if started2 {
		t.Fatal("expected started=false when container is already running")
	}

	// Timeout on synchronous runDevContainerUp must include actionable background=true guidance.
	slowCLI := filepath.Join(t.TempDir(), "slow-devcontainer")
	if err := os.WriteFile(slowCLI, []byte("#!/bin/sh\necho pulling image...\nexec sleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	slowRouter := NewRouter(ModeAuto, nil, slowCLI)
	slowRouter.devContainer.isRunningFn = func(_ context.Context, _ string) (bool, error) { return false, nil }

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err = slowRouter.devContainer.EnsureUp(ctx, repoWithDC)
	if err == nil {
		t.Fatal("expected EnsureUp to time out")
	}
	if !strings.Contains(err.Error(), "devcontainer up timed out") ||
		!strings.Contains(err.Error(), `action="up"`) ||
		!strings.Contains(err.Error(), "background=true") {
		t.Fatalf("expected actionable timeout guidance, got: %v", err)
	}

	// PrepareDevContainerLifecycleCommandWithCleanup builds expected up/rebuild argv.
	upCmd, upCleanup, err := router.PrepareDevContainerLifecycleCommandWithCleanup(context.Background(), repoWithDC, false)
	if err != nil {
		t.Fatalf("PrepareDevContainerLifecycleCommandWithCleanup(up): %v", err)
	}
	defer upCleanup()
	gotPreparedUp := upCmd.Args[1:]
	if len(gotPreparedUp) != 5 || gotPreparedUp[0] != "up" || gotPreparedUp[1] != "--override-config" || gotPreparedUp[3] != "--workspace-folder" || gotPreparedUp[4] != repoWithDC {
		t.Fatalf("unexpected prepared up args: got %q", gotPreparedUp)
	}
	rebuildCmd, rebuildCleanup, err := router.PrepareDevContainerLifecycleCommandWithCleanup(context.Background(), repoWithDC, true)
	if err != nil {
		t.Fatalf("PrepareDevContainerLifecycleCommandWithCleanup(rebuild): %v", err)
	}
	defer rebuildCleanup()
	gotPreparedRebuild := rebuildCmd.Args[1:]
	if len(gotPreparedRebuild) != 6 || gotPreparedRebuild[0] != "up" || gotPreparedRebuild[1] != "--remove-existing-container" || gotPreparedRebuild[2] != "--override-config" || gotPreparedRebuild[4] != "--workspace-folder" || gotPreparedRebuild[5] != repoWithDC {
		t.Fatalf("unexpected prepared rebuild args: got %q", gotPreparedRebuild)
	}
}

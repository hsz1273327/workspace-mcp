package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestShutdownCancelsInFlightSyncDevContainerControl(t *testing.T) {
	root := t.TempDir()
	const proj = "github.com/org/dc-shutdown"
	repo := filepath.Join(root, filepath.FromSlash(proj))
	if err := os.MkdirAll(filepath.Join(repo, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".devcontainer", "devcontainer.json"), []byte(`{"image":"alpine:3.19"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	startedMarker := filepath.Join(t.TempDir(), "started")
	fakeCLI := filepath.Join(t.TempDir(), "fake-devcontainer")
	script := "#!/bin/sh\necho started > \"" + startedMarker + "\"\nexec sleep 30\n"
	if err := os.WriteFile(fakeCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, fakeCLI)
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 20 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         4,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})

	errCh := make(chan error, 1)
	go func() {
		_, callErr := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
			Project: proj,
			WorkDir: proj,
			Action:  "up",
		})
		errCh <- callErr
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(startedMarker); statErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, statErr := os.Stat(startedMarker); statErr != nil {
		t.Fatalf("fake devcontainer CLI did not start in time: %v", statErr)
	}

	start := time.Now()
	mgr.Shutdown()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Shutdown took too long (%v); sync devcontainer lifecycle op may not have been canceled", elapsed)
	}

	select {
	case callErr := <-errCh:
		if callErr == nil {
			t.Fatal("expected ControlDevContainerWithOptions to fail after Shutdown cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ControlDevContainerWithOptions did not exit after Shutdown")
	}
}

func TestRunRuntimeGCOrphanReviewWorktreePrunesGitMetadata(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	repoRoot := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoRoot}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(repoRoot, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")

	wtBase := filepath.Join(mgr.guard.Root(), security.ReviewWorktreeDirName)
	if err := os.MkdirAll(wtBase, 0o755); err != nil {
		t.Fatal(err)
	}
	orphanWT := filepath.Join(wtBase, "rev-orphan-999")
	runGit("worktree", "add", "--detach", orphanWT, "HEAD")

	wtMetaDir := filepath.Join(repoRoot, ".git", "worktrees", "rev-orphan-999")
	if _, err := os.Stat(wtMetaDir); err != nil {
		t.Fatalf("expected worktree metadata %q to exist before GC: %v", wtMetaDir, err)
	}

	gcRes, err := mgr.RunRuntimeGC(context.Background(), []string{GCScopeOrphanReviewWorktrees}, false, time.Hour)
	if err != nil {
		t.Fatalf("RunRuntimeGC: %v", err)
	}
	if len(gcRes.Items) != 1 || gcRes.Items[0].Action != "removed" {
		t.Fatalf("expected 1 removed orphan worktree, got %+v", gcRes.Items)
	}
	if _, err := os.Stat(orphanWT); !os.IsNotExist(err) {
		t.Fatalf("expected orphan worktree dir %q to be removed, err=%v", orphanWT, err)
	}
	if _, err := os.Stat(wtMetaDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale git worktree metadata %q to be pruned, err=%v", wtMetaDir, err)
	}
}

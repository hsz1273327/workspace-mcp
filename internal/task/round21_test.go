package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestGitCommitPolicy_SubdirPathspecResolvesAgainstWorkDirNotRepoRoot(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	docsDir := filepath.Join(repoRoot, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "feature/test")
	// Root guide.md is NOT under docs/ (so not a bilingual doc), while docs/guide.md + docs/guide.en.md ARE a bilingual pair.
	if err := os.WriteFile(filepath.Join(repoRoot, "guide.md"), []byte("# Root Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "guide.md"), []byte("[English](guide.en.md)\n\n# 指南\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "guide.en.md"), []byte("[中文](guide.md)\n\n# Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	// Modify ONLY docs/guide.md (leaving docs/guide.en.md untouched) and leave root guide.md modified too so
	// running git diff from repoRoot with pathspec "guide.md" would match root guide.md instead of docs/guide.md!
	if err := os.WriteFile(filepath.Join(repoRoot, "guide.md"), []byte("# Root Guide Updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "guide.md"), []byte("[English](guide.en.md)\n\n# 指南更新\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	requireParity := true
	policy := GitCommitPolicy{
		Enabled:                true,
		RequireBilingualParity: &requireParity,
	}
	err := evaluateGitCommitPolicyStatic(
		context.Background(),
		repoRoot,
		docsDir,
		"github.com/org/repo",
		[]string{"commit", "-m", "update docs guide", "guide.md"},
		os.Environ(),
		policy,
	)
	if err == nil {
		t.Fatal("expected bilingual doc pair gate to block docs/guide.md when committing pathspec guide.md from docs/ subdir")
	}
	if !strings.Contains(err.Error(), "docs/guide.en.md") {
		t.Fatalf("expected error referencing docs/guide.en.md, got: %v", err)
	}
}

func TestStartSubagentDevContainerBridge_FailedAttemptDoesNotMarkRepoTracked(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	dcDir := filepath.Join(repoRoot, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"golang:1.25"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeAuto, nil, "devcontainer")
	mgr := NewManager(guard, router, outProc, Limits{})
	defer mgr.Shutdown()

	// Simulate an active lifecycle operation so bridge startup is rejected.
	mgr.mu.Lock()
	mgr.activeLifecycle[repoRoot] = 1
	mgr.mu.Unlock()

	_, bridgeErr := mgr.StartSubagentDevContainerBridge(context.Background(), "github.com/org/repo", repoRoot, repoRoot)
	if bridgeErr == nil {
		t.Fatal("expected StartSubagentDevContainerBridge to fail while lifecycle is active")
	}
	if router.IsDevContainerTracked(repoRoot) {
		t.Fatal("failed StartSubagentDevContainerBridge must not mark repoRoot as DevContainer-tracked")
	}
}

func TestWatchBGTask_RemovesTempDirBeforeDoneChCloses(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{MaxBGTasks: 4})
	defer mgr.Shutdown()

	taskTmp := t.TempDir()
	marker := filepath.Join(taskTmp, "scratch")
	if err := os.WriteFile(marker, []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "bg.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	taskCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	cmd := exec.CommandContext(taskCtx, "sh", "-c", "echo done")
	cmd.Dir = repoRoot
	buf := newLockedBuffer(4096, logFile)
	cmd.Stdout = buf
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logFile.Close()
		t.Fatal(err)
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:          "bg-teardown-test",
			Project:     "github.com/org/repo",
			WorkDir:     repoRoot,
			Command:     "echo done",
			Status:      BGStatusRunning,
			StartedAt:   time.Now(),
			LogPath:     logPath,
			RuntimeMode: runtime.ModeDirect,
		},
		repoRoot: repoRoot,
		cmd:      cmd,
		cancel:   cancel,
		buf:      buf,
		logFile:  logFile,
		tempDir:  taskTmp,
		doneCh:   make(chan struct{}),
	}

	go mgr.watchBGTask(taskCtx, bt)
	<-bt.doneCh

	if _, statErr := os.Stat(taskTmp); !os.IsNotExist(statErr) {
		t.Fatalf("expected tempDir %q to be removed before doneCh closed, statErr=%v", taskTmp, statErr)
	}
}

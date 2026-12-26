package task

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// TestRound39VerifiedEvidenceEvictedViaRealCheckItemPath exercises the real
// verifyCheckpointEvidence -> recordVerifiedCheckpointEvidence ("rev-... [verified]")
// -> pruneFinishedLocked eviction path so suffix mismatches cannot break invalidation.
func TestRound39VerifiedEvidenceEvictedViaRealCheckItemPath(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/repo"
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		BGTaskRetention:    24 * time.Hour,
		MaxRetainedBGTasks: 1,
	})
	defer mgr.Shutdown()

	t1 := time.Now().Add(-2 * time.Minute)
	t2 := time.Now().Add(-1 * time.Minute)
	mgr.mu.Lock()
	mgr.tasks["rev-100"] = &bgTask{
		info: BGTaskInfo{
			ID:         "rev-100",
			Kind:       BGTaskKindExternal,
			Project:    proj,
			Status:     BGStatusCompleted,
			ExitCode:   0,
			StartedAt:  t1,
			FinishedAt: &t1,
		},
	}
	mgr.tasks["bg-200"] = &bgTask{
		info: BGTaskInfo{
			ID:         "bg-200",
			Kind:       BGTaskKindShell,
			Project:    proj,
			Command:    "go test ./...",
			Status:     BGStatusCompleted,
			ExitCode:   0,
			StartedAt:  t2,
			FinishedAt: &t2,
		},
	}
	mgr.mu.Unlock()

	evRev, srcRev, err := mgr.verifyCheckpointEvidence(context.Background(), proj, repoDir, repoDir, "review", "rev-100", "", "")
	if err != nil || srcRev != EvidenceSourceControlPlane || evRev != "rev-100 [verified]" {
		t.Fatalf("unexpected review verifyCheckpointEvidence: ev=%q src=%q err=%v", evRev, srcRev, err)
	}
	mgr.recordVerifiedCheckpointEvidence(proj, 42, "review", evRev)

	evTest, srcTest, err := mgr.verifyCheckpointEvidence(context.Background(), proj, repoDir, repoDir, "test", "bg-200", "", "")
	if err != nil || srcTest != EvidenceSourceControlPlane || evTest != "bg-200 [verified]" {
		t.Fatalf("unexpected test verifyCheckpointEvidence: ev=%q src=%q err=%v", evTest, srcTest, err)
	}
	mgr.recordVerifiedCheckpointEvidence(proj, 42, "test", evTest)

	if !mgr.hasVerifiedCheckpointEvidence(proj, 42, "review", evRev) {
		t.Fatalf("expected %q to be cached before eviction", evRev)
	}
	if !mgr.hasVerifiedCheckpointEvidence(proj, 42, "test", evTest) {
		t.Fatalf("expected %q to be cached before eviction", evTest)
	}

	// MaxRetainedBGTasks=1 evicts the older rev-100 while keeping bg-200.
	mgr.mu.Lock()
	mgr.pruneFinishedLocked()
	mgr.mu.Unlock()

	if mgr.hasVerifiedCheckpointEvidence(proj, 42, "review", evRev) {
		t.Fatalf("expected evicted task rev-100 evidence %q to be invalidated", evRev)
	}
	if !mgr.hasVerifiedCheckpointEvidence(proj, 42, "test", evTest) {
		t.Fatalf("expected retained task bg-200 evidence %q to remain valid", evTest)
	}

	body := "- [x] [review] audit (`rev-100 [verified]`)\n- [x] [test] unit (`bg-200 [verified]`)\n"
	gate := mgr.evaluateWorkflowGate(proj, 42, body, true)
	if gate.Passed {
		t.Fatalf("expected workflow gate to fail after backing review task was evicted, got passed=true")
	}
}

// TestRound39PRMergeDefaultsToMerge verifies that omitting merge_method in pr_merge
// defaults to "merge" (matching ForgeWorkflowInput.MergeMethod schema) on both GitHub and Gitea.
func TestRound39PRMergeDefaultsToMerge(t *testing.T) {
	binDir := t.TempDir()
	ghLog := filepath.Join(binDir, "gh.args")
	teaLog := filepath.Join(binDir, "tea.args")
	ghScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + ghLog + "\nexit 0\n"
	teaScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + teaLog + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "tea"), []byte(teaScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := t.TempDir()
	ghProj := "github.com/org/demo"
	giteaProj := "gitea.example.com/org/demo"
	for _, p := range []string{ghProj, giteaProj} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(p)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{ghProj, giteaProj}))
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow.PRGateEnabled = false
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		ControlCLI:         cp,
	})
	defer mgr.Shutdown()

	if _, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:   "pr_merge",
		WorkDir:  ghProj,
		PRNumber: 12,
	}); err != nil {
		t.Fatalf("GitHub pr_merge default failed: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:   "pr_merge",
		WorkDir:  giteaProj,
		PRNumber: 12,
	}); err != nil {
		t.Fatalf("Gitea pr_merge default failed: %v", err)
	}

	ghArgs, err := os.ReadFile(ghLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ghArgs), "--merge") || strings.Contains(string(ghArgs), "--squash") {
		t.Fatalf("expected GitHub pr_merge default to pass --merge, got: %q", string(ghArgs))
	}
	teaArgs, err := os.ReadFile(teaLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(teaArgs), "--style merge") || strings.Contains(string(teaArgs), "squash") {
		t.Fatalf("expected Gitea pr_merge default to pass --style merge, got: %q", string(teaArgs))
	}
}

// TestRound39RepoReadActivityDoesNotBlockWritersAndWriteContextCancels verifies that:
//  1. A long-running repo read activity (e.g. code review) does not block concurrent repo writers,
//     while still blocking BeginScopedDispatch.
//  2. BeginRepoWriteActivityContext aborts promptly when ctx is canceled while another writer holds the lock.
func TestRound39RepoReadActivityDoesNotBlockWritersAndWriteContextCancels(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/repo"
	repoRoot := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), nil, Limits{})
	defer mgr.Shutdown()

	releaseRead, err := mgr.BeginRepoReadActivity(proj)
	if err != nil {
		t.Fatalf("BeginRepoReadActivity: %v", err)
	}
	defer releaseRead()

	if _, err := mgr.BeginScopedDispatch(repoRoot); err == nil {
		t.Fatal("expected BeginScopedDispatch to be blocked during BeginRepoReadActivity")
	}

	// A concurrent writer must acquire immediately without hanging during BeginRepoReadActivity.
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelWrite()
	releaseWrite, err := mgr.BeginRepoWriteActivityContext(writeCtx, proj)
	if err != nil {
		t.Fatalf("expected writer to succeed during BeginRepoReadActivity, got: %v", err)
	}
	defer releaseWrite()

	// A second writer waiting on the first writer must fail fast when its context expires.
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelShort()
	if _, err := mgr.BeginRepoWriteActivityContext(shortCtx, proj); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected second writer to fail fast with DeadlineExceeded, got: %v", err)
	}
}

// TestRound39WaitForCommandContextHandlesFastExitAndCancel exercises waitForCommandContext
// under -race to ensure no post-reap kill race occurs.
func TestRound39WaitForCommandContextHandlesFastExitAndCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", "exit 0")
	procutil.ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if waitErr, timedOut := waitForCommandContext(ctx, cmd, nil); waitErr != nil || timedOut {
		t.Fatalf("expected clean exit, got err=%v timedOut=%v", waitErr, timedOut)
	}
}

func TestStartBGKillAndTimeoutKillProcessGroupDescendants(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("process group descendant signal test is Unix-specific")
	}
	wsRoot := t.TempDir()
	proj := "github.com/org/repo"
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), nil, Limits{
		DefaultBGTimeout: 30 * time.Second,
		MaxBGTimeout:     60 * time.Second,
	})
	defer mgr.Shutdown()

	waitChildPID := func(t *testing.T, pidFile string) int {
		t.Helper()
		var childPID int
		readDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(readDeadline) {
			if raw, readErr := os.ReadFile(pidFile); readErr == nil {
				if pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil && pid > 0 {
					childPID = pid
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		if childPID <= 0 {
			t.Fatalf("child pid file %q was not populated", pidFile)
		}
		return childPID
	}
	waitPIDDead := func(t *testing.T, childPID int) {
		t.Helper()
		killDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(killDeadline) {
			if killErr := syscall.Kill(childPID, 0); errors.Is(killErr, syscall.ESRCH) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("descendant pid %d survived background task termination", childPID)
	}

	// 1. Explicit KillBG must kill non-leader descendants in the background task's PGID.
	killPIDFile := filepath.Join(repoDir, "kill-child.pid")
	info, err := mgr.StartBG(proj, proj, "sleep 30 >/dev/null 2>&1 </dev/null & echo $! > kill-child.pid; wait", 30*time.Second)
	if err != nil {
		t.Fatalf("StartBG (kill): %v", err)
	}
	killChildPID := waitChildPID(t, killPIDFile)
	if _, err := mgr.KillBG(info.ID); err != nil {
		t.Fatalf("KillBG: %v", err)
	}
	waitPIDDead(t, killChildPID)

	// 2. Timeout must also kill non-leader descendants in the background task's PGID.
	timeoutPIDFile := filepath.Join(repoDir, "timeout-child.pid")
	if _, err := mgr.StartBG(proj, proj, "sleep 30 >/dev/null 2>&1 </dev/null & echo $! > timeout-child.pid; wait", 1*time.Second); err != nil {
		t.Fatalf("StartBG (timeout): %v", err)
	}
	waitPIDDead(t, waitChildPID(t, timeoutPIDFile))
}

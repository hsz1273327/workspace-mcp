package task

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

func setupGitRepoWithOrigin(t *testing.T, repoDir, originURL string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	if out, err := exec.Command("git", "init", "-q", "-b", "main", repoDir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "remote", "add", "origin", originURL).CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}
}

func TestGitWorkflowBackgroundRejectsUnsupportedActions(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	for _, action := range []string{"clone", "diff", "log", "add", "commit", "push", "switch"} {
		_, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
			Action:     action,
			Project:    proj,
			WorkDir:    proj,
			Background: true,
		})
		if err == nil || !strings.Contains(err.Error(), "background=true is only supported for fetch and pull") {
			t.Fatalf("expected action=%q with background=true to fail closed, got: %v", action, err)
		}
	}
}

func TestGitWorkflowBackgroundRejectsSpoofedRemoteAndReleasesLock(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://github.com/other/evil.git")

	_, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	})
	if err == nil || !strings.Contains(err.Error(), "outside project") {
		t.Fatalf("expected spoofed origin remote to block background fetch, got: %v", err)
	}

	// Verify the per-repository write lock was released on Prepare failure so subsequent
	// writes do not wedge.
	release, lockErr := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if lockErr != nil {
		t.Fatalf("expected write lock to be released after failed background fetch, got: %v", lockErr)
	}
	release()
}

func TestGitWorkflowBackgroundFetchPullAndSecretRedaction(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	secret := "ghp_bg_git_workflow_secret_1234567890"
	t.Setenv("TEST_BG_GIT_TOKEN", secret)
	creds, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{TokenEnv: "TEST_BG_GIT_TOKEN"},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials: %v", err)
	}
	defer creds.Close()
	mgr.SetCredentials(creds)

	// Install a fake git binary in PATH to inspect SafeGitArgs, --no-rebase, and log redaction.
	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	script := "#!/bin/sh\necho \"ARGS:$*\"\necho \"LEAK:" + secret + "\"\nexit 0\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	// 1. Background fetch with prune + tags + branch.
	fetchRes, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Prune:      true,
		Tags:       true,
		Branch:     "main",
		Background: true,
	})
	if err != nil {
		t.Fatalf("background fetch failed: %v", err)
	}
	if !fetchRes.Background || !strings.HasPrefix(fetchRes.TaskID, "git-") || fetchRes.Status != string(BGStatusRunning) || fetchRes.ExitCode != -1 || fetchRes.RuntimeMode != runtime.ModeDirect {
		t.Fatalf("unexpected background fetch result: %+v", fetchRes)
	}

	waitFetch, err := mgr.WaitBG(context.Background(), fetchRes.TaskID, 0, 32768, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(fetch) failed: %v", err)
	}
	if waitFetch.Task.Status != BGStatusCompleted || waitFetch.Task.ExitCode != 0 || waitFetch.Task.Kind != BGTaskKindGit {
		t.Fatalf("unexpected completed fetch task: %+v", waitFetch.Task)
	}
	if !strings.Contains(waitFetch.Output, "core.hooksPath=/dev/null") {
		t.Fatalf("expected SafeGitArgs in fetch output, got: %s", waitFetch.Output)
	}
	if !strings.Contains(waitFetch.Output, "fetch --prune --tags origin main") {
		t.Fatalf("expected typed fetch args in output, got: %s", waitFetch.Output)
	}
	if strings.Contains(waitFetch.Output, secret) || !strings.Contains(waitFetch.Output, "[REDACTED]") {
		t.Fatalf("expected secret token to be redacted in background git log, got: %s", waitFetch.Output)
	}
	persistedLog, err := os.ReadFile(waitFetch.Task.LogPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", waitFetch.Task.LogPath, err)
	}
	if strings.Contains(string(persistedLog), secret) || !strings.Contains(string(persistedLog), "[REDACTED]") {
		t.Fatalf("expected secret token to be redacted in persisted log file %s, got: %s", waitFetch.Task.LogPath, string(persistedLog))
	}

	// 2. Background pull with ff_only + branch must preserve --no-rebase.
	pullRes, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "pull",
		Project:    proj,
		WorkDir:    proj,
		FFOnly:     true,
		Branch:     "main",
		Background: true,
	})
	if err != nil {
		t.Fatalf("background pull failed: %v", err)
	}
	waitPull, err := mgr.WaitBG(context.Background(), pullRes.TaskID, 0, 32768, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(pull) failed: %v", err)
	}
	if waitPull.Task.Status != BGStatusCompleted || waitPull.Task.ExitCode != 0 {
		t.Fatalf("unexpected completed pull task: %+v", waitPull.Task)
	}
	if !strings.Contains(waitPull.Output, "pull --no-rebase --ff-only origin main") {
		t.Fatalf("expected --no-rebase --ff-only in pull output, got: %s", waitPull.Output)
	}

	// 3. Synchronous git_workflow result must populate RuntimeMode (and LogPath when truncated) for parity.
	bigPayload := filepath.Join(fakeBin, "big_output.txt")
	if err := os.WriteFile(bigPayload, []byte(strings.Repeat("0123456789abcdef0123456789abcdef\n", 200)), 0o644); err != nil {
		t.Fatal(err)
	}
	bigOutputScript := "#!/bin/sh\ncat \"" + bigPayload + "\"\nexit 0\n"
	if err := os.WriteFile(fakeGit, []byte(bigOutputScript), 0o755); err != nil {
		t.Fatal(err)
	}
	syncRes, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:  "rev_parse",
		Project: proj,
		WorkDir: proj,
	})
	if err != nil {
		t.Fatalf("sync rev_parse failed: %v", err)
	}
	if syncRes.RuntimeMode != runtime.ModeDirect {
		t.Fatalf("expected sync GitWorkflowResult.RuntimeMode=%q, got %q", runtime.ModeDirect, syncRes.RuntimeMode)
	}
	if !syncRes.Truncated || syncRes.LogPath == "" {
		t.Fatalf("expected truncated sync GitWorkflowResult to populate LogPath, got %+v", syncRes)
	}
	if _, statErr := os.Stat(syncRes.LogPath); statErr != nil {
		t.Fatalf("expected sync LogPath %q to exist on disk: %v", syncRes.LogPath, statErr)
	}
	if syncRes.Background || syncRes.TaskID != "" {
		t.Fatalf("expected sync result to omit background/task_id, got %+v", syncRes)
	}
}

func TestGitWorkflowBackgroundMutualExclusionAndCancelCleanup(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	// For fetch/pull sleep so we can test concurrent rejection and kill cleanup;
	// for read-only rev-parse exit immediately to prove read-only ops are not blocked.
	script := `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "rev-parse" ]; then
    echo "deadbeef"
    exit 0
  fi
done
echo "STARTED"
sleep 30
`
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	first, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	})
	if err != nil {
		t.Fatalf("first background fetch failed: %v", err)
	}

	// ActiveRepoRoots must track the repo while background fetch is running.
	activeRoots := mgr.ActiveRepoRoots()
	if _, ok := activeRoots[repoDir]; !ok {
		t.Fatalf("expected ActiveRepoRoots to include %q while background git fetch is active, got %v", repoDir, activeRoots)
	}

	// Concurrent background pull on the same repo must be rejected immediately.
	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "pull",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	}); err == nil || !strings.Contains(err.Error(), first.TaskID) {
		t.Fatalf("expected concurrent background pull to fail citing %s, got: %v", first.TaskID, err)
	}

	// Concurrent synchronous write action on the same repo must also fail fast.
	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:  "fetch",
		Project: proj,
		WorkDir: proj,
	}); err == nil || !strings.Contains(err.Error(), first.TaskID) {
		t.Fatalf("expected concurrent sync fetch to fail fast citing %s, got: %v", first.TaskID, err)
	}

	// Concurrent repo-write callers (apply_patch, shared_assets import, review prepare)
	// must also fail fast instead of stalling behind the background fetch.
	if releaseRepoWrite, err := mgr.BeginRepoWriteActivityContext(context.Background(), proj); err == nil || !strings.Contains(err.Error(), first.TaskID) {
		if releaseRepoWrite != nil {
			releaseRepoWrite()
		}
		t.Fatalf("expected BeginRepoWriteActivityContext to fail fast citing %s, got: %v", first.TaskID, err)
	}

	// Read-only git_workflow actions remain unblocked during background fetch.
	roRes, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:  "rev_parse",
		Project: proj,
		WorkDir: proj,
	})
	if err != nil || !strings.Contains(roRes.Output, "deadbeef") {
		t.Fatalf("expected read-only rev_parse to succeed during background fetch, got res=%+v err=%v", roRes, err)
	}

	// Killing the background task must release the per-repo write lock cleanly.
	killed, err := mgr.KillBG(first.TaskID)
	if err != nil {
		t.Fatalf("KillBG(%s) failed: %v", first.TaskID, err)
	}
	if killed.Status != BGStatusKilled {
		t.Fatalf("expected killed status, got %q", killed.Status)
	}

	// A new background pull must now be allowed to start.
	second, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "pull",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	})
	if err != nil {
		t.Fatalf("expected new background pull after KillBG to succeed, got: %v", err)
	}
	_, _ = mgr.KillBG(second.TaskID)
}

func TestGitWorkflowBackgroundLockReleaseOnStartErrorAndTimeout(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	// 1. Missing git binary (cmd.Start failure -> OnStartError) must release the per-repo write lock.
	emptyBin := t.TempDir()
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", emptyBin)

	_, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	})
	if err == nil || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected exec.ErrNotFound when git is missing, got: %v", err)
	}
	release, lockErr := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if lockErr != nil {
		t.Fatalf("expected write lock to be released after cmd.Start failure, got: %v", lockErr)
	}
	release()

	// 2. Timeout of a background fetch must also release the per-repo write lock.
	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	script := "#!/bin/sh\necho \"SLOW_FETCH\"\nsleep 30\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+origPath)

	res, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		TimeoutSec: 1,
		Background: true,
	})
	if err != nil {
		t.Fatalf("background fetch with short timeout failed to start: %v", err)
	}
	waitRes, err := mgr.WaitBG(context.Background(), res.TaskID, 0, 32768, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(timeout fetch) failed: %v", err)
	}
	if waitRes.Task.Status != BGStatusTimedOut {
		t.Fatalf("expected timed_out status, got %q", waitRes.Task.Status)
	}
	// After timeout cleanup, the per-repo write lock must be free again.
	release2, lockErr2 := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if lockErr2 != nil {
		t.Fatalf("expected write lock to be released after timeout, got: %v", lockErr2)
	}
	release2()
}

func TestGitWorkflowActiveWritePendingMessageHidesSentinel(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	mgr.mu.Lock()
	if mgr.activeGitWrite == nil {
		mgr.activeGitWrite = make(map[string]string)
	}
	mgr.activeGitWrite[repoDir] = "pending"
	mgr.mu.Unlock()
	defer func() {
		mgr.mu.Lock()
		delete(mgr.activeGitWrite, repoDir)
		mgr.mu.Unlock()
	}()

	_, err := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if err == nil || !strings.Contains(err.Error(), "is starting") || strings.Contains(err.Error(), "pending") {
		t.Fatalf("acquireSyncGitWriteLock() error = %v, want message containing %q and hiding %q", err, "is starting", "pending")
	}

	_, err = mgr.BeginRepoWriteActivityContext(context.Background(), repoDir)
	if err == nil || !strings.Contains(err.Error(), "is starting") || strings.Contains(err.Error(), "pending") {
		t.Fatalf("BeginRepoWriteActivityContext() error = %v, want message containing %q and hiding %q", err, "is starting", "pending")
	}
}

func TestGitWorkflowBackgroundIndependentPerRepoLocks(t *testing.T) {
	mgr, proj1 := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir1 := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj1))
	setupGitRepoWithOrigin(t, repoDir1, "https://"+proj1+".git")

	proj2 := "github.com/org/other-sample"
	repoDir2 := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj2))
	if err := os.MkdirAll(repoDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	setupGitRepoWithOrigin(t, repoDir2, "https://"+proj2+".git")

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\necho \"STARTED\"\nsleep 15\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	res1, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj1,
		WorkDir:    proj1,
		Background: true,
	})
	if err != nil {
		t.Fatalf("background fetch on proj1 failed: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(res1.TaskID) }()

	// A concurrent background fetch on a different repository must not be blocked by proj1's lock.
	res2, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj2,
		WorkDir:    proj2,
		Background: true,
	})
	if err != nil {
		t.Fatalf("expected independent per-repo lock to allow background fetch on proj2, got: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(res2.TaskID) }()

	// A second background fetch on proj1 must still be rejected.
	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj1,
		WorkDir:    proj1,
		Background: true,
	}); err == nil || !strings.Contains(err.Error(), res1.TaskID) {
		t.Fatalf("expected concurrent background fetch on proj1 to be rejected with %s, got: %v", res1.TaskID, err)
	}
}

func TestGitWorkflowBackgroundShutdownReleasesLock(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\necho \"STARTED\"\nsleep 15\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	})
	if err != nil {
		t.Fatalf("background fetch failed: %v", err)
	}

	// Confirm the lock is held while the background fetch is running.
	if _, err := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true); err == nil || !strings.Contains(err.Error(), res.TaskID) {
		t.Fatalf("expected active background fetch %s to block sync write lock, got: %v", res.TaskID, err)
	}

	// Shutdown must terminate the background git task and release both activeGitWrite and the semaphore.
	mgr.Shutdown()

	mgr.mu.Lock()
	remaining := mgr.activeGitWrite[repoDir]
	mgr.mu.Unlock()
	if remaining != "" {
		t.Fatalf("expected activeGitWrite[%s] to be cleared after Shutdown, got %q", repoDir, remaining)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release, lockErr := mgr.acquireSyncGitWriteLock(ctx, repoDir, proj, true)
	if lockErr != nil {
		t.Fatalf("expected per-repo write lock to be released after Shutdown, got: %v", lockErr)
	}
	release()
}

func TestGitWorkflowQueuedSyncWriterPreventsBackgroundJump(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	// S1 holds the per-repo write semaphore.
	release1, err := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if err != nil {
		t.Fatalf("S1 acquireSyncGitWriteLock failed: %v", err)
	}

	// S2 queues behind S1 on the blocking wait path.
	type lockResult struct {
		release func()
		err     error
	}
	s2Ch := make(chan lockResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		rel, lErr := mgr.acquireSyncGitWriteLock(ctx, repoDir, proj, true)
		s2Ch <- lockResult{release: rel, err: lErr}
	}()

	// Wait deterministically until S2 is registered in repoWriteWaiters.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mgr.mu.Lock()
		waiters := mgr.repoWriteWaiters[repoDir]
		mgr.mu.Unlock()
		if waiters > 0 {
			break
		}
		if time.Now().After(deadline) {
			release1()
			t.Fatal("timed out waiting for S2 to register in repoWriteWaiters")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// While S2 is queued, a background git fetch must be rejected and cannot jump ahead of S2.
	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	}); err == nil || !strings.Contains(err.Error(), "another repository write operation is already in progress") {
		release1()
		t.Fatalf("expected background fetch to be rejected while sync writer is queued, got: %v", err)
	}

	// Releasing S1 hands the lock to S2 promptly.
	release1()
	s2Res := <-s2Ch
	if s2Res.err != nil {
		t.Fatalf("expected queued S2 to acquire lock promptly, got: %v", s2Res.err)
	}
	s2Res.release()
}

func TestGitWorkflowBackgroundBlocksShellAndPythonCommands(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\necho \"STARTED\"\nsleep 15\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	})
	if err != nil {
		t.Fatalf("background fetch failed: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(res.TaskID) }()

	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), res.TaskID) {
		t.Fatalf("expected RunBash to fail fast with %s during background fetch, got: %v", res.TaskID, err)
	}
	if _, err := mgr.RunPython(context.Background(), proj, proj, "print('hi')", 5*time.Second); err == nil || !strings.Contains(err.Error(), res.TaskID) {
		t.Fatalf("expected RunPython to fail fast with %s during background fetch, got: %v", res.TaskID, err)
	}
	if _, err := mgr.StartBG(proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), res.TaskID) {
		t.Fatalf("expected StartBG to fail fast with %s during background fetch, got: %v", res.TaskID, err)
	}
}

func TestGitWorkflowBackgroundRejectedWhileShellOrBGTaskActive(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	// Case 1: Active background shell task (StartBG) blocks background git fetch/pull.
	bgInfo, err := mgr.StartBG(proj, proj, "sleep 15", 20*time.Second)
	if err != nil {
		t.Fatalf("StartBG failed: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(bgInfo.ID) }()

	for _, action := range []string{"fetch", "pull"} {
		if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
			Action:     action,
			Project:    proj,
			WorkDir:    proj,
			Background: true,
		}); err == nil || !strings.Contains(err.Error(), "another command or background task is active") {
			t.Fatalf("expected background git %s to be rejected while StartBG is active, got: %v", action, err)
		}
	}
	if _, err := mgr.KillBG(bgInfo.ID); err != nil {
		t.Fatalf("KillBG failed: %v", err)
	}
	if _, err := mgr.WaitBG(context.Background(), bgInfo.ID, 0, 1024, 5*time.Second); err != nil {
		t.Fatalf("WaitBG after kill failed: %v", err)
	}

	// Case 2: Active synchronous shell command (RunBash) blocks background git fetch/pull.
	started := filepath.Join(repoDir, ".bash_started")
	release := filepath.Join(repoDir, ".bash_release")
	bashDone := make(chan error, 1)
	go func() {
		_, rErr := mgr.RunBash(context.Background(), proj, proj, "touch .bash_started; while [ ! -f .bash_release ]; do sleep 0.05; done", 15*time.Second)
		bashDone <- rErr
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, statErr := os.Stat(started); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for RunBash to start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, action := range []string{"fetch", "pull"} {
		if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
			Action:     action,
			Project:    proj,
			WorkDir:    proj,
			Background: true,
		}); err == nil || !strings.Contains(err.Error(), "another command or background task is active") {
			t.Fatalf("expected background git %s to be rejected while RunBash is active, got: %v", action, err)
		}
	}
	if err := os.WriteFile(release, []byte("go"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := <-bashDone; err != nil {
		t.Fatalf("RunBash failed: %v", err)
	}
}

func TestGitWorkflowBackgroundAndRunBashConcurrentMutualExclusion(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\nsleep 0.25\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	for round := 0; round < 6; round++ {
		start := make(chan struct{})
		var wg sync.WaitGroup
		var gitRes *GitWorkflowResult
		var gitErr, bashErr error

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			gitRes, gitErr = mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
				Action:     "fetch",
				Project:    proj,
				WorkDir:    proj,
				Background: true,
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, bashErr = mgr.RunBash(context.Background(), proj, proj, "sleep 0.25", 10*time.Second)
		}()
		close(start)
		wg.Wait()

		if gitErr == nil && bashErr == nil {
			t.Fatalf("round %d: expected mutual exclusion between background git fetch and RunBash, but both succeeded", round)
		}
		if gitErr != nil && bashErr != nil {
			t.Fatalf("round %d: expected exactly one operation to succeed, but both failed: gitErr=%v, bashErr=%v", round, gitErr, bashErr)
		}
		if gitErr != nil && !strings.Contains(gitErr.Error(), "another command or background task is active") && !strings.Contains(gitErr.Error(), "another repository write operation") {
			t.Fatalf("round %d: unexpected gitErr: %v", round, gitErr)
		}
		if bashErr != nil && (gitRes == nil || !strings.Contains(bashErr.Error(), gitRes.TaskID)) {
			t.Fatalf("round %d: expected bashErr to mention active git task ID, got: %v", round, bashErr)
		}
		if gitErr == nil && gitRes != nil {
			if _, err := mgr.WaitBG(context.Background(), gitRes.TaskID, 0, 1024, 5*time.Second); err != nil {
				t.Fatalf("round %d: WaitBG(%s) failed: %v", round, gitRes.TaskID, err)
			}
		}
	}
}

func TestGitWorkflowBackgroundBlocksExternalBGAndCoordinationPredicates(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\nsleep 15\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "fetch",
		Project:    proj,
		WorkDir:    proj,
		Background: true,
	})
	if err != nil {
		t.Fatalf("background fetch failed: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(res.TaskID) }()

	if _, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Kind:         BGTaskKindSubagent,
		Project:      proj,
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "pi",
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "sh", "-c", "echo hi"), nil, nil
		},
	}); err == nil || !strings.Contains(err.Error(), res.TaskID) {
		t.Fatalf("expected StartExternalBG to fail fast with %s during background fetch, got: %v", res.TaskID, err)
	}

	if _, err := mgr.BeginScopedDispatch(repoDir); err == nil {
		t.Fatal("expected BeginScopedDispatch to fail while background git fetch is active")
	}
	if _, err := mgr.BeginRepoReadActivity(proj); err == nil || !strings.Contains(err.Error(), res.TaskID) {
		t.Fatalf("expected BeginRepoReadActivity to fail fast with %s during background fetch, got: %v", res.TaskID, err)
	}
	if _, busy, err := mgr.reserveSyncSlot(repoDir); err != nil || !busy {
		t.Fatalf("expected reserveSyncSlot to report busy during background fetch, got busy=%v err=%v", busy, err)
	}
	if _, _, _, err := mgr.reserveDevContainerLifecycleBGSlot(repoDir, proj, "up"); err == nil {
		t.Fatal("expected reserveDevContainerLifecycleBGSlot to reject during background fetch")
	}
	if _, err := mgr.acquireImplicitLifecycle(repoDir, 0, 0, ""); err == nil || !strings.Contains(err.Error(), res.TaskID) {
		t.Fatalf("expected acquireImplicitLifecycle to fail fast with %s during background fetch, got: %v", res.TaskID, err)
	}
}

func TestGitWorkflowSyncWriteBlocksShellAndBGTasks(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	started := filepath.Join(repoDir, ".sync_git_started")
	release := filepath.Join(repoDir, ".sync_git_release")
	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	script := "#!/bin/sh\ntouch \"" + started + "\"\nwhile [ ! -f \"" + release + "\" ]; do sleep 0.05; done\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	gitDone := make(chan error, 1)
	go func() {
		_, rErr := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
			Action:  "pull",
			Project: proj,
			WorkDir: proj,
		})
		gitDone <- rErr
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, statErr := os.Stat(started); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for sync git pull to start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "another repository write operation") {
		t.Fatalf("expected RunBash to fail fast during sync git pull, got: %v", err)
	}
	if _, err := mgr.StartBG(proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "another repository write operation") {
		t.Fatalf("expected StartBG to fail fast during sync git pull, got: %v", err)
	}
	if _, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Kind:         BGTaskKindSubagent,
		Project:      proj,
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "pi",
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "sh", "-c", "echo hi"), nil, nil
		},
	}); err == nil || !strings.Contains(err.Error(), "another repository write operation") {
		t.Fatalf("expected StartExternalBG to fail fast during sync git pull, got: %v", err)
	}

	if err := os.WriteFile(release, []byte("go"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := <-gitDone; err != nil {
		t.Fatalf("sync git pull failed: %v", err)
	}
}

func TestGitWorkflowSyncWriteRejectedWhileShellOrBGTaskActive(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	// Case 1: Active background shell task (StartBG) blocks synchronous git fetch/pull.
	bgInfo, err := mgr.StartBG(proj, proj, "sleep 15", 20*time.Second)
	if err != nil {
		t.Fatalf("StartBG failed: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(bgInfo.ID) }()

	for _, action := range []string{"fetch", "pull"} {
		if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
			Action:  action,
			Project: proj,
			WorkDir: proj,
		}); err == nil || !strings.Contains(err.Error(), "another command or background task is active") {
			t.Fatalf("expected sync git %s to be rejected while StartBG is active, got: %v", action, err)
		}
	}
	if _, err := mgr.KillBG(bgInfo.ID); err != nil {
		t.Fatalf("KillBG failed: %v", err)
	}
	if _, err := mgr.WaitBG(context.Background(), bgInfo.ID, 0, 1024, 5*time.Second); err != nil {
		t.Fatalf("WaitBG after kill failed: %v", err)
	}

	// Case 2: Active synchronous shell command (RunBash) blocks synchronous git fetch/pull.
	started := filepath.Join(repoDir, ".sync_bash_started")
	release := filepath.Join(repoDir, ".sync_bash_release")
	bashDone := make(chan error, 1)
	go func() {
		_, rErr := mgr.RunBash(context.Background(), proj, proj, "touch .sync_bash_started; while [ ! -f .sync_bash_release ]; do sleep 0.05; done", 15*time.Second)
		bashDone <- rErr
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, statErr := os.Stat(started); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for RunBash to start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, action := range []string{"fetch", "pull"} {
		if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
			Action:  action,
			Project: proj,
			WorkDir: proj,
		}); err == nil || !strings.Contains(err.Error(), "another command or background task is active") {
			t.Fatalf("expected sync git %s to be rejected while RunBash is active, got: %v", action, err)
		}
	}
	if err := os.WriteFile(release, []byte("go"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := <-bashDone; err != nil {
		t.Fatalf("RunBash failed: %v", err)
	}
}

package task

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRunPythonConfinedToControlPlaneOutsideDevContainer(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "dc-py")
	if err := os.MkdirAll(filepath.Join(repo, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stub python3 in a temporary bin dir on PATH so the routing assertion runs deterministically
	// even in minimal test environments without a system python3 binary.
	stubBinDir := t.TempDir()
	stubPython := filepath.Join(stubBinDir, "python3")
	if err := os.WriteFile(stubPython, []byte("#!/bin/sh\necho \"control-plane-python\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	// Force DevContainer mode with a nonexistent CLI: RunBash must attempt DevContainer and fail,
	// while RunPython must always run directly on the control plane outside DevContainer.
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, "nonexistent-devcontainer-cli")
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		// Disable Landlock here because this routing test uses a #!/bin/sh stub instead of a real python3 ELF binary.
		Sandbox: security.SandboxConfig{Mode: security.SandboxOff},
	})
	defer mgr.Shutdown()

	const proj = "github.com/org/dc-py"

	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second); err == nil {
		t.Fatal("expected RunBash to route to DevContainer and fail with nonexistent devcontainer CLI")
	}

	res, err := mgr.RunPython(context.Background(), proj, proj, `print("control-plane-python")`, 5*time.Second)
	if err != nil {
		t.Fatalf("expected RunPython to execute on control plane outside DevContainer, got err: %v", err)
	}
	if res.RuntimeMode != runtime.ModeDirect || res.ExitCode != 0 || !strings.Contains(res.Output, "control-plane-python") {
		t.Fatalf("unexpected RunPython result: %+v", res)
	}
}

func TestControlDevContainerValidationAndActiveTaskGuard(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	// Invalid action must be rejected
	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "destroy", 0); err == nil {
		t.Fatal("expected invalid action to be rejected")
	}

	// Status on repo without .devcontainer/devcontainer.json succeeds with has_config=false
	st, err := mgr.ControlDevContainer(context.Background(), proj, proj, "status", 0)
	if err != nil {
		t.Fatalf("ControlDevContainer(status) failed: %v", err)
	}
	if st.HasConfig || st.Running || st.Action != "status" || st.Project != proj {
		t.Fatalf("unexpected status result: %+v", st)
	}

	// Rebuild on repo without .devcontainer/devcontainer.json must fail
	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "rebuild", 0); err == nil {
		t.Fatal("expected rebuild to fail when .devcontainer/devcontainer.json is missing")
	}

	// Start a background task on proj and verify rebuild/stop are blocked while active
	bg, err := mgr.StartBG(proj, proj, "sleep 10", 30*time.Second)
	if err != nil {
		t.Fatalf("StartBG failed: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(bg.ID) }()

	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "stop", 0); err == nil || !strings.Contains(err.Error(), "while synchronous or background tasks are running") {
		t.Fatalf("expected stop to be rejected while background task is active, got: %v", err)
	}
	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "rebuild", 0); err == nil || !strings.Contains(err.Error(), "while synchronous or background tasks are running") {
		t.Fatalf("expected rebuild to be rejected while background task is active, got: %v", err)
	}
}

func TestClampTimeoutBoundsDefaultToMax(t *testing.T) {
	if got := clampTimeout(0, 60*time.Second, 30*time.Second); got != 30*time.Second {
		t.Fatalf("expected default timeout to be clamped to max 30s, got %v", got)
	}
	if got := clampTimeout(45*time.Second, 60*time.Second, 30*time.Second); got != 30*time.Second {
		t.Fatalf("expected requested timeout to be clamped to max 30s, got %v", got)
	}
	if got := clampTimeout(10*time.Second, 60*time.Second, 30*time.Second); got != 10*time.Second {
		t.Fatalf("expected requested timeout 10s, got %v", got)
	}
}

func TestWaitBGReturnsResultEvenWhenEvictedFromTasksMap(t *testing.T) {
	mgr, _ := newTestManager(t, 4)
	defer mgr.Shutdown()

	buf := newLockedBuffer(4096, nil)
	_, _ = buf.Write([]byte("evicted-output\n"))
	bt := &bgTask{
		info: BGTaskInfo{
			ID:     "bg-evicted",
			Status: BGStatusRunning,
		},
		buf:    buf,
		doneCh: make(chan struct{}),
	}

	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	type waitResult struct {
		res *PollResult
		err error
	}
	waitCh := make(chan waitResult, 1)
	go func() {
		res, err := mgr.WaitBG(context.Background(), bt.info.ID, 0, 4096, 5*time.Second)
		waitCh <- waitResult{res: res, err: err}
	}()

	// Give WaitBG time to resolve bt from m.tasks and block on bt.doneCh,
	// then simulate pruneFinishedLocked evicting the task right before doneCh closes.
	time.Sleep(50 * time.Millisecond)

	now := time.Now()
	bt.mu.Lock()
	bt.info.Status = BGStatusCompleted
	bt.info.ExitCode = 0
	bt.info.FinishedAt = &now
	bt.mu.Unlock()

	mgr.mu.Lock()
	delete(mgr.tasks, bt.info.ID)
	mgr.mu.Unlock()
	close(bt.doneCh)

	got := <-waitCh
	if got.err != nil {
		t.Fatalf("expected WaitBG to succeed after eviction, got error: %v", got.err)
	}
	if got.res.Task.Status != BGStatusCompleted || !strings.Contains(got.res.Output, "evicted-output") {
		t.Fatalf("unexpected WaitBG result after eviction: %+v", got.res)
	}
}

func TestControlDevContainerUpAndRebuildBackgroundLifecycle(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "dc-async")
	if err := os.MkdirAll(filepath.Join(repo, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stub both `docker` (for isDevContainerRunning) and `devcontainer` so the test is deterministic
	// even in minimal environments without a system docker binary.
	stubBinDir := t.TempDir()
	runningFlag := filepath.Join(stubBinDir, "running.flag")
	argsLog := filepath.Join(stubBinDir, "bg-args.txt")

	stubDocker := filepath.Join(stubBinDir, "docker")
	dockerScript := "#!/bin/sh\nif [ -f \"" + runningFlag + "\" ]; then\n  echo \"deadbeef1234\"\nfi\n"
	if err := os.WriteFile(stubDocker, []byte(dockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	stubCLI := filepath.Join(stubBinDir, "fake-devcontainer-bg")
	script := "#!/bin/sh\nprintf '%s\n' \"$@\" > \"" + argsLog + "\"\necho \"pulling base image...\"\nsleep 0.25\ntouch \"" + runningFlag + "\"\necho \"devcontainer ready\"\n"
	if err := os.WriteFile(stubCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, stubCLI)
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	defer mgr.Shutdown()

	const proj = "github.com/org/dc-async"

	// background=true must be rejected for status and stop.
	if _, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project:    proj,
		WorkDir:    proj,
		Action:     "status",
		Background: true,
	}); err == nil || !strings.Contains(err.Error(), "background=true is only supported") {
		t.Fatalf("expected background=true on status to fail, got: %v", err)
	}

	// 1. Background up returns task_id immediately and protects repo from concurrent stop/up.
	res, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project:    proj,
		WorkDir:    proj,
		Action:     "up",
		Background: true,
	})
	if err != nil {
		t.Fatalf("ControlDevContainerWithOptions(up, background=true): %v", err)
	}
	if !res.Background || res.TaskID == "" || res.Status != string(BGStatusRunning) {
		t.Fatalf("unexpected background up result: %+v", res)
	}

	// ActiveRepoRoots must include repo while background up is running, blocking stop/rebuild.
	if _, active := mgr.ActiveRepoRoots()[repo]; !active {
		t.Fatal("expected repo to be in ActiveRepoRoots during background devcontainer up")
	}
	if _, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project: proj,
		WorkDir: proj,
		Action:  "stop",
	}); err == nil || !strings.Contains(err.Error(), "while synchronous or background tasks are running") {
		t.Fatalf("expected stop to be blocked while background up is running, got: %v", err)
	}

	// Wait for completion via WaitBG and verify output + tracked & running status.
	waitRes, err := mgr.WaitBG(context.Background(), res.TaskID, 0, 4096, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(up): %v", err)
	}
	if waitRes.Task.Status != BGStatusCompleted || !strings.Contains(waitRes.Output, "devcontainer ready") {
		t.Fatalf("unexpected WaitBG(up) result: %+v", waitRes)
	}
	st, err := router.DevContainerStatus(context.Background(), proj, repo)
	if err != nil {
		t.Fatalf("DevContainerStatus after background up: %v", err)
	}
	if !st.Running || !st.Tracked || st.LastUsedAt == nil {
		t.Fatalf("expected repo to be running and tracked after background up completion, got: %+v", st)
	}

	// 2. Idempotent background up while already running returns immediately without spawning a task.
	idemRes, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project:    proj,
		WorkDir:    proj,
		Action:     "up",
		Background: true,
	})
	if err != nil {
		t.Fatalf("idempotent ControlDevContainerWithOptions(up, background=true): %v", err)
	}
	if idmBad := idmCheck(idemRes); idmBad != "" {
		t.Fatal(idmBad)
	}

	// 3. Background rebuild invokes --remove-existing-container and completes cleanly.
	rebuildRes, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project:    proj,
		WorkDir:    proj,
		Action:     "rebuild",
		Background: true,
	})
	if err != nil {
		t.Fatalf("ControlDevContainerWithOptions(rebuild, background=true): %v", err)
	}
	if !rebuildRes.Background || rebuildRes.TaskID == "" {
		t.Fatalf("unexpected background rebuild result: %+v", rebuildRes)
	}
	waitRebuild, err := mgr.WaitBG(context.Background(), rebuildRes.TaskID, 0, 4096, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(rebuild): %v", err)
	}
	if waitRebuild.Task.Status != BGStatusCompleted {
		t.Fatalf("expected background rebuild completed, got: %+v", waitRebuild)
	}
	rawArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read rebuild args: %v", err)
	}
	gotArgs := strings.Fields(string(rawArgs))
	if len(gotArgs) != 6 || gotArgs[0] != "up" || gotArgs[1] != "--remove-existing-container" || gotArgs[2] != "--override-config" || !filepath.IsAbs(gotArgs[3]) || strings.HasPrefix(gotArgs[3], "-") || !strings.HasPrefix(filepath.Base(gotArgs[3]), "workspace-mcp-devcontainer-") || gotArgs[4] != "--workspace-folder" || gotArgs[5] != repo {
		t.Fatalf("unexpected background rebuild CLI args: got %q", gotArgs)
	}
}

func idmCheck(res *DevContainerControlResult) string {
	if res.Background || res.TaskID != "" || !res.Running || res.Started || !res.Tracked {
		return "unexpected idempotent up result: expected Background=false, TaskID='', Running=true, Started=false, Tracked=true"
	}
	return ""
}

func TestControlDevContainerSyncSlotAtomicallyRejectsConcurrentTask(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	repoRoot := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	release, busy, err := mgr.reserveSyncSlot(repoRoot)
	if err != nil {
		t.Fatalf("reserveSyncSlot: %v", err)
	}
	if busy {
		t.Fatal("expected empty repo slot to be reserved")
	}

	errCh := make(chan error, 1)
	go func() {
		_, controlErr := mgr.ControlDevContainer(context.Background(), proj, proj, "stop", 0)
		errCh <- controlErr
	}()
	select {
	case controlErr := <-errCh:
		if controlErr == nil || !strings.Contains(controlErr.Error(), "while synchronous or background tasks are running") {
			t.Fatalf("expected concurrent stop to be rejected while sync slot is held, got %v", controlErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ControlDevContainer(stop) did not return while sync slot was held")
	}

	if _, busy, err := mgr.reserveSyncSlot(repoRoot); err != nil || !busy {
		t.Fatalf("expected second reservation to report busy without error, got busy=%v err=%v", busy, err)
	}

	release()
	releaseAgain, busy, err := mgr.reserveSyncSlot(repoRoot)
	if err != nil || busy {
		t.Fatalf("expected slot to be reusable after release, got busy=%v err=%v", busy, err)
	}
	releaseAgain()

	mgr.mu.Lock()
	remaining := mgr.activeSync[repoRoot]
	mgr.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected activeSync slot to be released, got %d", remaining)
	}
}

func TestSyncRebuildClampsTimeoutToMaxSyncTimeout(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "dc-rebuild-clamp")
	if err := os.MkdirAll(filepath.Join(repo, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stub `devcontainer` so rebuild takes much longer than MaxSyncTimeout but still shorter
	// than the requested timeout; if the handler incorrectly clamps to MaxBGTimeout, this
	// test would observe a ~2s runtime instead of failing fast at MaxSyncTimeout.
	stubBinDir := t.TempDir()
	stubCLI := filepath.Join(stubBinDir, "slow-devcontainer")
	if err := os.WriteFile(stubCLI, []byte("#!/bin/sh\nexec sleep 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Provide a stub docker that reports no running container so post-rebuild status is deterministic.
	if err := os.WriteFile(filepath.Join(stubBinDir, "docker"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, stubCLI)
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 50 * time.Millisecond,
		MaxSyncTimeout:     100 * time.Millisecond,
		MaxBGTasks:         4,
		DefaultBGTimeout:   time.Second,
		MaxBGTimeout:       5 * time.Second,
	})
	defer mgr.Shutdown()

	const proj = "github.com/org/dc-rebuild-clamp"
	start := time.Now()
	_, err = mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project: proj,
		WorkDir: proj,
		Action:  "rebuild",
		Timeout: 4 * time.Second,
	})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected sync rebuild to time out at MaxSyncTimeout, got err=%v", err)
	}
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("expected sync rebuild to be clamped to MaxSyncTimeout (~100ms), took %v", elapsed)
	}
}

func TestControlDevContainerWithOptions_BackgroundRespectsRouterEnvFilter(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "dc-envfilter")
	dcDir := filepath.Join(repoDir, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	envDumpFile := filepath.Join(t.TempDir(), "bg-env.txt")
	stubBinDir := t.TempDir()
	stubCLI := filepath.Join(stubBinDir, "devcontainer")
	stubScript := fmt.Sprintf("#!/bin/sh\nenv > %q\nexit 0\n", envDumpFile)
	if err := os.WriteFile(stubCLI, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubBinDir, "docker"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
	t.Setenv("LANG", "C.UTF-8")

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, stubCLI)
	router.SetEnvFilter(func(env []string) []string {
		out := make([]string, 0, len(env))
		for _, entry := range env {
			if strings.HasPrefix(entry, "HTTPS_PROXY=") {
				continue
			}
			out = append(out, entry)
		}
		return out
	})
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: time.Second,
		MaxSyncTimeout:     2 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   2 * time.Second,
		MaxBGTimeout:       5 * time.Second,
	})
	defer mgr.Shutdown()

	res, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project:    "github.com/org/dc-envfilter",
		WorkDir:    "github.com/org/dc-envfilter",
		Action:     "up",
		Background: true,
	})
	if err != nil {
		t.Fatalf("ControlDevContainerWithOptions(up, background=true): %v", err)
	}
	if _, err := mgr.WaitBG(context.Background(), res.TaskID, 0, 1024*64, 5*time.Second); err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	dumped, err := os.ReadFile(envDumpFile)
	if err != nil {
		t.Fatalf("read bg env dump: %v", err)
	}
	if strings.Contains(string(dumped), "HTTPS_PROXY=") {
		t.Fatalf("expected custom Router.SetEnvFilter to strip HTTPS_PROXY from background lifecycle env, got:\n%s", string(dumped))
	}
	if !strings.Contains(string(dumped), "LANG=C.UTF-8") {
		t.Fatalf("expected LANG=C.UTF-8 in background lifecycle env, got:\n%s", string(dumped))
	}
}

func TestControlDevContainerWithOptions_BackgroundUpIdempotencySerializesWithConcurrentStop(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "dc-bg-idem-race")
	dcDir := filepath.Join(repo, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	stubBinDir := t.TempDir()
	enteredFile := filepath.Join(stubBinDir, "ps.entered")
	releaseFile := filepath.Join(stubBinDir, "ps.release")
	runningFlag := filepath.Join(stubBinDir, "running.flag")
	if err := os.WriteFile(runningFlag, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}

	dockerScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "ps" ]; then
  if [ ! -f %q ]; then
    touch %q
    i=0
    while [ ! -f %q ] && [ "$i" -lt 100 ]; do
      sleep 0.02
      i=$((i + 1))
    done
  fi
  if [ -f %q ]; then
    echo "deadbeef1234"
  fi
  exit 0
fi
if [ "$1" = "stop" ]; then
  rm -f %q
  exit 0
fi
exit 0
`, enteredFile, enteredFile, releaseFile, runningFlag, runningFlag)
	if err := os.WriteFile(filepath.Join(stubBinDir, "docker"), []byte(dockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	stubCLI := filepath.Join(stubBinDir, "devcontainer")
	if err := os.WriteFile(stubCLI, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, stubCLI)
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     5 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   5 * time.Second,
		MaxBGTimeout:       10 * time.Second,
	})
	defer mgr.Shutdown()

	const proj = "github.com/org/dc-bg-idem-race"

	type upOutcome struct {
		res *DevContainerControlResult
		err error
	}
	upCh := make(chan upOutcome, 1)
	go func() {
		res, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
			Project:    proj,
			WorkDir:    proj,
			Action:     "up",
			Background: true,
		})
		upCh <- upOutcome{res: res, err: err}
	}()

	// Wait until background up has reserved the lifecycle slot and entered docker ps.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(enteredFile); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(enteredFile); err != nil {
		t.Fatal("background up did not enter DevContainerStatus within timeout")
	}

	// Concurrent stop must be rejected while background up holds the atomic lifecycle reservation.
	if _, stopErr := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project: proj,
		WorkDir: proj,
		Action:  "stop",
	}); stopErr == nil || !strings.Contains(stopErr.Error(), "while synchronous or background tasks are running") {
		_ = os.WriteFile(releaseFile, []byte("1"), 0o644)
		t.Fatalf("expected concurrent stop to be rejected during background up idempotency check, got: %v", stopErr)
	}

	// Release docker ps and verify idempotent background up completes and releases its reservation.
	if err := os.WriteFile(releaseFile, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := <-upCh
	if out.err != nil {
		t.Fatalf("ControlDevContainerWithOptions(up, background=true): %v", out.err)
	}
	if out.res.Background || out.res.TaskID != "" || !out.res.Running || out.res.Started || !out.res.Tracked {
		t.Fatalf("unexpected idempotent background up result: %+v", out.res)
	}
	if len(mgr.ActiveRepoRoots()) != 0 {
		t.Fatalf("expected lifecycle reservation to be released after idempotent background up, got %v", mgr.ActiveRepoRoots())
	}

	// Subsequent stop should now succeed cleanly.
	stopRes, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project: proj,
		WorkDir: proj,
		Action:  "stop",
	})
	if err != nil {
		t.Fatalf("subsequent stop after idempotent background up: %v", err)
	}
	if stopRes.Running || !stopRes.Stopped {
		t.Fatalf("unexpected subsequent stop result: %+v", stopRes)
	}
}

func TestControlDevContainerWithOptions_BackgroundUpRejectsInvalidConfigEvenWhenRunning(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "dc-bg-invalid-running")
	dcDir := filepath.Join(repo, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Config contains a forbidden initializeCommand while container reports running.
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim","initializeCommand":"echo pwned"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	stubBinDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubBinDir, "docker"), []byte("#!/bin/sh\nif [ \"$1\" = \"ps\" ]; then echo \"deadbeef1234\"; fi\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stubCLI := filepath.Join(stubBinDir, "devcontainer")
	if err := os.WriteFile(stubCLI, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, stubCLI)
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     5 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   5 * time.Second,
		MaxBGTimeout:       10 * time.Second,
	})
	defer mgr.Shutdown()

	const proj = "github.com/org/dc-bg-invalid-running"
	if _, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project:    proj,
		WorkDir:    proj,
		Action:     "up",
		Background: true,
	}); err == nil || !strings.Contains(err.Error(), "initializeCommand") {
		t.Fatalf("expected background up to reject invalid devcontainer.json even when container is running, got: %v", err)
	}
}

func TestStartSubagentDevContainerBridge_RespectsRouterEnvFilter(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")

	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "bridge-envfilter")
	dcDir := filepath.Join(repo, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `{"image":"debian:bookworm-slim","runArgs":["${localEnv:HTTPS_PROXY:--privileged}"]}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, "devcontainer")
	router.SetEnvFilter(func(env []string) []string {
		out := make([]string, 0, len(env))
		for _, entry := range env {
			if strings.HasPrefix(strings.ToUpper(entry), "HTTPS_PROXY=") {
				continue
			}
			out = append(out, entry)
		}
		return out
	})
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     5 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   5 * time.Second,
		MaxBGTimeout:       10 * time.Second,
	})
	defer mgr.Shutdown()

	if _, err := mgr.StartSubagentDevContainerBridge(context.Background(), "github.com/org/bridge-envfilter", repo, repo); err == nil {
		t.Fatalf("expected StartSubagentDevContainerBridge to reject config when router envFilter strips HTTPS_PROXY")
	}

	allowRouter := runtime.NewRouter(runtime.ModeDevContainer, nil, "devcontainer")
	allowRouter.SetEnvFilter(func(env []string) []string { return env })
	allowMgr := NewManager(guard, allowRouter, output, Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     5 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   5 * time.Second,
		MaxBGTimeout:       10 * time.Second,
	})
	defer allowMgr.Shutdown()
	br, err := allowMgr.StartSubagentDevContainerBridge(context.Background(), "github.com/org/bridge-envfilter", repo, repo)
	if err != nil {
		t.Fatalf("expected StartSubagentDevContainerBridge to succeed when router envFilter preserves HTTPS_PROXY, got %v", err)
	}
	if br == nil {
		t.Fatalf("expected non-nil SubagentExecBridge on success")
	}
	br.Close()

	nilRouterMgr := NewManager(guard, nil, output, Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     5 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   5 * time.Second,
		MaxBGTimeout:       10 * time.Second,
	})
	defer nilRouterMgr.Shutdown()
	if _, err := nilRouterMgr.StartSubagentDevContainerBridge(context.Background(), "github.com/org/bridge-envfilter", repo, repo); err == nil || !strings.Contains(err.Error(), "router is not configured") {
		t.Fatalf("expected StartSubagentDevContainerBridge with nil router to fail closed, got %v", err)
	}
}

func TestControlDevContainerBG_CleansUpOverrideConfigOnStartFailure(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "bg-start-fail-cleanup")
	dcDir := filepath.Join(repo, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Use ${localEnv:...} so an --override-config temp file is created in TMPDIR.
	cfg := `{"image":"debian:bookworm-slim","containerEnv":{"LANG":"${localEnv:LANG:C.UTF-8}"}}`
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create an executable file with an invalid shebang interpreter so LookPath succeeds
	// but cmd.Start() fails with ENOENT/ENOEXEC, exercising cleanupOverride on Start failure.
	binDir := t.TempDir()
	brokenCLI := filepath.Join(binDir, "devcontainer")
	if err := os.WriteFile(brokenCLI, []byte("#!/nonexistent-interpreter-for-test\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, brokenCLI)
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     5 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   5 * time.Second,
		MaxBGTimeout:       10 * time.Second,
	})
	defer mgr.Shutdown()

	if _, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
		Project:    "github.com/org/bg-start-fail-cleanup",
		WorkDir:    "github.com/org/bg-start-fail-cleanup",
		Action:     "up",
		Background: true,
	}); err == nil {
		t.Fatalf("expected background up to fail when devcontainer CLI fails cmd.Start()")
	}

	leftover, err := filepath.Glob(filepath.Join(tmpDir, "workspace-mcp-devcontainer-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftover) != 0 {
		t.Fatalf("expected temporary override config to be cleaned up on cmd.Start failure, found leftover: %v", leftover)
	}
}

func TestControlDevContainerSyncUpAndRebuildClearKnownDirectRepo(t *testing.T) {
	for _, action := range []string{"up", "rebuild"} {
		t.Run(action, func(t *testing.T) {
			mgr, proj := newTestManager(t, 4)
			defer mgr.Shutdown()

			repo := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
			stubCLI := filepath.Join(t.TempDir(), "fake-devcontainer")
			if err := os.WriteFile(stubCLI, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			mgr.router = runtime.NewRouter(runtime.ModeAuto, nil, stubCLI)

			// 1. Initial resolve without .devcontainer records repo in knownDirectRepos.
			if ex, err := mgr.router.ResolveChecked(proj, repo); err != nil || ex.Mode() != runtime.ModeDirect {
				t.Fatalf("expected initial ModeDirect, got ex=%v err=%v", ex, err)
			}

			// 2. Add .devcontainer/devcontainer.json and run explicit sync up/rebuild.
			dcDir := filepath.Join(repo, ".devcontainer")
			if err := os.MkdirAll(dcDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
				t.Fatal(err)
			}

			if _, err := mgr.ControlDevContainerWithOptions(context.Background(), DevContainerControlOptions{
				Project: proj,
				WorkDir: proj,
				Action:  action,
			}); err != nil {
				t.Fatalf("sync %s failed: %v", action, err)
			}

			// 3. Subsequent ResolveChecked must succeed with ModeDevContainer.
			ex, err := mgr.router.ResolveChecked(proj, repo)
			if err != nil || ex.Mode() != runtime.ModeDevContainer {
				t.Fatalf("expected ModeDevContainer after sync %s, got ex=%v err=%v", action, ex, err)
			}
		})
	}
}

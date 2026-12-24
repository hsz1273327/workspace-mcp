package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// disableDevContainerValidation lets tests that use synthetic/non-existent workspace
// directories exercise exec/up wiring without a real .devcontainer/devcontainer.json.
func disableDevContainerValidation(e *DevContainerExecutor) *DevContainerExecutor {
	e.validateFn = func(string) error { return nil }
	return e
}

func TestRouterSelectionAndCommandPreparation(t *testing.T) {
	root := t.TempDir()
	projWithDC := filepath.Join(root, "with-dc")
	projPlain := filepath.Join(root, "plain")

	if err := os.MkdirAll(filepath.Join(projWithDC, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projWithDC, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projPlain, 0o755); err != nil {
		t.Fatal(err)
	}

	router := NewRouter(ModeAuto, map[string]Mode{
		"forced-direct": ModeDirect,
	}, "devcontainer")
	router.devContainer.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return true, nil
	}

	execDC := router.Resolve("with-dc", projWithDC)
	if execDC.Mode() != ModeDevContainer {
		t.Fatalf("expected devcontainer mode for project with .devcontainer, got %q", execDC.Mode())
	}

	execPlain := router.Resolve("plain", projPlain)
	if execPlain.Mode() != ModeDirect {
		t.Fatalf("expected direct mode for plain project, got %q", execPlain.Mode())
	}

	execOverride := router.Resolve("forced-direct", projWithDC)
	if execOverride.Mode() != ModeDirect {
		t.Fatalf("expected project override to force direct mode, got %q", execOverride.Mode())
	}

	cmd, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		ProjectName: "with-dc",
		WorkDir:     projWithDC,
		Command:     "go",
		Args:        []string{"test", "./..."},
	})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	if len(cmd.Args) < 6 || cmd.Args[1] != "exec" || cmd.Args[2] != "--workspace-folder" || cmd.Args[3] != projWithDC || cmd.Args[4] != "go" {
		t.Errorf("unexpected devcontainer command args: %v", cmd.Args)
	}
}

func TestDevContainerOnDemandEnsureUpAndReuse(t *testing.T) {
	execDC := disableDevContainerValidation(NewDevContainerExecutor("devcontainer"))

	var running atomic.Bool
	var upCalls atomic.Int32

	execDC.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return running.Load(), nil
	}
	execDC.upFn = func(_ context.Context, _ string) error {
		upCalls.Add(1)
		running.Store(true)
		return nil
	}

	repoRoot := "/workspaces/github.com/org/demo"
	// First call: container not running -> must run `up` once before `exec`
	if _, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		ProjectName: "github.com/org/demo",
		RepoRoot:    repoRoot,
		WorkDir:     repoRoot,
		Command:     "bash",
		Args:        []string{"-c", "echo hi"},
	}); err != nil {
		t.Fatalf("first PrepareCommand failed: %v", err)
	}
	if got := upCalls.Load(); got != 1 {
		t.Fatalf("expected 1 devcontainer up call on cold start, got %d", got)
	}
	if _, ok := execDC.LastUsed(repoRoot); !ok {
		t.Fatal("expected LastUsed timestamp to be recorded after EnsureUp")
	}

	// Second call: container already running -> must reuse without calling `up` again
	if _, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		ProjectName: "github.com/org/demo",
		RepoRoot:    repoRoot,
		WorkDir:     repoRoot,
		Command:     "bash",
		Args:        []string{"-c", "echo again"},
	}); err != nil {
		t.Fatalf("second PrepareCommand failed: %v", err)
	}
	if got := upCalls.Load(); got != 1 {
		t.Fatalf("expected reuse to skip devcontainer up (still 1 call), got %d", got)
	}
}

func TestDevContainerEnsureUpConcurrentSingleFlight(t *testing.T) {
	execDC := disableDevContainerValidation(NewDevContainerExecutor("devcontainer"))

	var running atomic.Bool
	var upCalls atomic.Int32

	execDC.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return running.Load(), nil
	}
	execDC.upFn = func(_ context.Context, _ string) error {
		upCalls.Add(1)
		time.Sleep(40 * time.Millisecond)
		running.Store(true)
		return nil
	}

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := execDC.PrepareCommand(context.Background(), CommandSpec{
				ProjectName: "github.com/org/demo",
				RepoRoot:    "/workspaces/github.com/org/demo",
				WorkDir:     "/workspaces/github.com/org/demo",
				Command:     "bash",
				Args:        []string{"-c", "echo concurrent"},
			})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent PrepareCommand failed: %v", err)
		}
	}
	if got := upCalls.Load(); got != 1 {
		t.Fatalf("expected concurrent startups to serialize into 1 up call, got %d", got)
	}
}

func TestDevContainerShellFallbackAndSubdir(t *testing.T) {
	execDC := disableDevContainerValidation(NewDevContainerExecutor("devcontainer"))
	execDC.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return true, nil
	}

	repoRoot := "/workspaces/github.com/org/demo"
	subDir := filepath.Join(repoRoot, "services", "api")

	// Root bash -c wraps with POSIX sh fallback
	cmdRoot, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: repoRoot,
		WorkDir:  repoRoot,
		Command:  "bash",
		Args:     []string{"-c", "echo hello"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand (root bash): %v", err)
	}
	wantRoot := []string{
		"devcontainer", "exec", "--workspace-folder", repoRoot,
		"sh", "-c", devContainerShellFallbackScript, "_", "echo hello",
	}
	if strings.Join(cmdRoot.Args, "\x00") != strings.Join(wantRoot, "\x00") {
		t.Fatalf("unexpected root bash fallback args:\ngot:  %q\nwant: %q", cmdRoot.Args, wantRoot)
	}

	// Subdir bash -c targets repoRoot as --workspace-folder and cd's into services/api
	cmdSub, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: repoRoot,
		WorkDir:  subDir,
		Command:  "bash",
		Args:     []string{"-c", "pwd"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand (subdir bash): %v", err)
	}
	wantSub := []string{
		"devcontainer", "exec", "--workspace-folder", repoRoot,
		"sh", "-c", devContainerSubdirShellFallbackScript, "_", "services/api", "pwd",
	}
	if strings.Join(cmdSub.Args, "\x00") != strings.Join(wantSub, "\x00") {
		t.Fatalf("unexpected subdir bash fallback args:\ngot:  %q\nwant: %q", cmdSub.Args, wantSub)
	}

	// Subdir non-bash command (e.g. python3) cd's into services/api before exec
	cmdPy, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: repoRoot,
		WorkDir:  subDir,
		Command:  "python3",
		Args:     []string{"-c", "print(1)"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand (subdir python3): %v", err)
	}
	wantPy := []string{
		"devcontainer", "exec", "--workspace-folder", repoRoot,
		"sh", "-c", devContainerSubdirExecScript, "_", "services/api", "python3", "-c", "print(1)",
	}
	if strings.Join(cmdPy.Args, "\x00") != strings.Join(wantPy, "\x00") {
		t.Fatalf("unexpected subdir python3 args:\ngot:  %q\nwant: %q", cmdPy.Args, wantPy)
	}
}

func TestDevContainerExecIDInjectionAndCleanup(t *testing.T) {
	router := NewRouter(ModeDevContainer, nil, "devcontainer")
	router.devContainer.validateFn = func(string) error { return nil }
	router.devContainer.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return true, nil
	}

	var cleanedFolder, cleanedID string
	var cleanupCalls int
	router.devContainer.cleanupExecFn = func(_ context.Context, workspaceFolder, execID string) error {
		cleanupCalls++
		cleanedFolder = workspaceFolder
		cleanedID = execID
		return nil
	}

	repoRoot := "/workspaces/github.com/org/demo"
	cmd, err := router.Resolve("github.com/org/demo", repoRoot).PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: repoRoot,
		WorkDir:  repoRoot,
		ExecID:   "bg-1-999",
		Command:  "bash",
		Args:     []string{"-c", "sleep 60"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand with ExecID failed: %v", err)
	}
	want := []string{
		"devcontainer", "exec", "--workspace-folder", repoRoot,
		"--remote-env", "WORKSPACE_MCP_EXEC_ID=bg-1-999",
		"sh", "-c", devContainerShellFallbackScript, "_", "sleep 60",
	}
	if strings.Join(cmd.Args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("unexpected exec args with ExecID:\ngot:  %q\nwant: %q", cmd.Args, want)
	}

	// Empty execID should be a no-op
	if err := router.CleanupDevContainerExecution(context.Background(), repoRoot, ""); err != nil {
		t.Fatalf("CleanupDevContainerExecution(empty) failed: %v", err)
	}
	if cleanupCalls != 0 {
		t.Fatalf("expected 0 cleanup calls for empty execID, got %d", cleanupCalls)
	}

	if err := router.CleanupDevContainerExecution(context.Background(), repoRoot, "bg-1-999"); err != nil {
		t.Fatalf("CleanupDevContainerExecution failed: %v", err)
	}
	if cleanupCalls != 1 || cleanedFolder != repoRoot || cleanedID != "bg-1-999" {
		t.Fatalf("unexpected cleanup invocation: calls=%d folder=%q id=%q", cleanupCalls, cleanedFolder, cleanedID)
	}
}

func TestDevContainerReclaimIdleActiveExemptionAndRestart(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	execDC := disableDevContainerValidation(NewDevContainerExecutor("devcontainer"))
	execDC.nowFn = func() time.Time { return now }

	running := map[string]bool{
		"/workspaces/old":    true,
		"/workspaces/busy":   true,
		"/workspaces/recent": true,
	}
	var upCalls atomic.Int32
	execDC.isRunningFn = func(_ context.Context, folder string) (bool, error) {
		return running[folder], nil
	}
	execDC.upFn = func(_ context.Context, folder string) error {
		upCalls.Add(1)
		running[folder] = true
		return nil
	}

	var stopped []string
	execDC.stopFn = func(_ context.Context, workDir string) error {
		stopped = append(stopped, workDir)
		running[workDir] = false
		return nil
	}

	execDC.Touch("/workspaces/old")
	execDC.Touch("/workspaces/busy")
	now = now.Add(90 * time.Minute)
	execDC.Touch("/workspaces/recent")
	// TouchIfTracked ignores untracked repos and refreshes tracked repos
	execDC.TouchIfTracked("/workspaces/untracked")
	if _, ok := execDC.LastUsed("/workspaces/untracked"); ok {
		t.Fatal("TouchIfTracked must not start tracking untracked workspaces")
	}
	now = now.Add(45 * time.Minute)

	active := map[string]struct{}{
		"/workspaces/busy": {},
	}
	reclaimed := execDC.ReclaimIdle(context.Background(), 2*time.Hour, active)
	if len(reclaimed) != 1 || reclaimed[0] != "/workspaces/old" {
		t.Fatalf("expected only /workspaces/old reclaimed, got %v", reclaimed)
	}
	if len(stopped) != 1 || stopped[0] != "/workspaces/old" {
		t.Fatalf("expected stopFn called for /workspaces/old, got %v", stopped)
	}
	if _, ok := execDC.LastUsed("/workspaces/old"); ok {
		t.Error("expected reclaimed workspace to be evicted from lastUsed")
	}
	if _, ok := execDC.LastUsed("/workspaces/busy"); !ok {
		t.Error("expected active-task workspace to remain tracked and exempted from reclaim")
	}
	if _, ok := execDC.LastUsed("/workspaces/recent"); !ok {
		t.Error("expected recent workspace to remain tracked")
	}

	// Next command on reclaimed repo must automatically trigger `devcontainer up` again
	if _, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: "/workspaces/old",
		WorkDir:  "/workspaces/old",
		Command:  "bash",
		Args:     []string{"-c", "echo restarted"},
	}); err != nil {
		t.Fatalf("PrepareCommand after reclaim failed: %v", err)
	}
	if got := upCalls.Load(); got != 1 {
		t.Fatalf("expected 1 devcontainer up restart call after reclaim, got %d", got)
	}
}

func TestRouterAutoModeBlocksSilentDowngrade(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "demo")
	dcDir := filepath.Join(repo, ".devcontainer")
	dcFile := filepath.Join(dcDir, "devcontainer.json")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dcFile, []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	router := NewRouter(ModeAuto, nil, "devcontainer")

	// 1. Initial resolve sees .devcontainer/devcontainer.json -> ModeDevContainer.
	exec1, err := router.ResolveChecked("github.com/org/demo", repo)
	if err != nil {
		t.Fatalf("initial ResolveChecked failed: %v", err)
	}
	if exec1.Mode() != ModeDevContainer {
		t.Fatalf("expected ModeDevContainer, got %q", exec1.Mode())
	}

	// 2. Removing .devcontainer/devcontainer.json must refuse silent downgrade to DirectExecutor.
	if err := os.Remove(dcFile); err != nil {
		t.Fatal(err)
	}
	if _, err := router.ResolveChecked("github.com/org/demo", repo); err == nil || !strings.Contains(err.Error(), "refusing silent downgrade") {
		t.Fatalf("expected silent downgrade error after removing devcontainer.json, got %v", err)
	}
	// Unchecked Resolve must fail closed to ModeDevContainer rather than ModeDirect.
	if execFallback := router.Resolve("github.com/org/demo", repo); execFallback.Mode() != ModeDevContainer {
		t.Fatalf("expected Resolve to fail closed to ModeDevContainer, got %q", execFallback.Mode())
	}

	// 3. Restoring .devcontainer/devcontainer.json allows DevContainer again.
	if err := os.WriteFile(dcFile, []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	execRestored, err := router.ResolveChecked("github.com/org/demo", repo)
	if err != nil || execRestored.Mode() != ModeDevContainer {
		t.Fatalf("expected restored ModeDevContainer, got exec=%v err=%v", execRestored, err)
	}

	// 4. MarkDevContainerTracked also prevents downgrade even without prior ResolveChecked.
	repo2 := filepath.Join(root, "github.com", "org", "tracked-only")
	if err := os.MkdirAll(repo2, 0o755); err != nil {
		t.Fatal(err)
	}
	router.MarkDevContainerTracked(repo2)
	if _, err := router.ResolveChecked("github.com/org/tracked-only", repo2); err == nil || !strings.Contains(err.Error(), "refusing silent downgrade") {
		t.Fatalf("expected anti-downgrade error for tracked repo without devcontainer.json, got %v", err)
	}

	// 5. Explicit ModeDirect override permits direct execution.
	routerOverride := NewRouter(ModeAuto, map[string]Mode{"github.com/org/demo": ModeDirect}, "devcontainer")
	execOv, err := routerOverride.ResolveChecked("github.com/org/demo", repo)
	if err != nil || execOv.Mode() != ModeDirect {
		t.Fatalf("expected explicit ModeDirect override to succeed, got exec=%v err=%v", execOv, err)
	}
}

func TestDevContainerReclaimIdleSerializesWithEnsureUp(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	execDC := disableDevContainerValidation(NewDevContainerExecutor("devcontainer"))
	execDC.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	const dir = "/workspaces/race-reclaim"
	execDC.Touch(dir)

	mu.Lock()
	now = now.Add(3 * time.Hour)
	mu.Unlock()

	enteredUp := make(chan struct{})
	finishUp := make(chan struct{})
	var stopCalls atomic.Int32

	execDC.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return false, nil
	}
	execDC.upFn = func(_ context.Context, _ string) error {
		close(enteredUp)
		<-finishUp
		return nil
	}
	execDC.stopFn = func(_ context.Context, _ string) error {
		stopCalls.Add(1)
		return nil
	}

	upErrCh := make(chan error, 1)
	go func() {
		upErrCh <- execDC.EnsureUp(context.Background(), dir)
	}()

	<-enteredUp

	reclaimDone := make(chan []string, 1)
	go func() {
		reclaimDone <- execDC.ReclaimIdle(context.Background(), 2*time.Hour, nil)
	}()

	// ReclaimIdle must block on workspaceLock(dir) while EnsureUp is in progress.
	select {
	case got := <-reclaimDone:
		t.Fatalf("ReclaimIdle returned while EnsureUp still held workspaceLock: %v", got)
	case <-time.After(40 * time.Millisecond):
	}

	close(finishUp)
	if err := <-upErrCh; err != nil {
		t.Fatalf("EnsureUp failed: %v", err)
	}
	reclaimed := <-reclaimDone
	if len(reclaimed) != 0 {
		t.Fatalf("expected 0 reclaimed workspaces after EnsureUp refreshed lastUsed, got %v", reclaimed)
	}
	if got := stopCalls.Load(); got != 0 {
		t.Fatalf("expected stopFn not to be called when EnsureUp refreshed lastUsed, got %d", got)
	}
}

func TestDirectExecutorPrepareCommandIsContextLess(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	execDirect := &DirectExecutor{}
	cmd, err := execDirect.PrepareCommand(ctx, CommandSpec{
		ProjectName: "plain",
		WorkDir:     dir,
		Command:     "true",
	})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	if cmd.Cancel != nil {
		t.Fatalf("expected nil cmd.Cancel for context-less DirectExecutor command")
	}
	if cmd.WaitDelay != 0 {
		t.Fatalf("expected zero cmd.WaitDelay, got %v", cmd.WaitDelay)
	}
	//Why: exec.Command does not embed ctx, so Start() must not fail with context.Canceled
	// when started independently; callers enforce cancellation via procutil.WaitWithContext.
	if err := cmd.Start(); err != nil {
		t.Fatalf("expected context-less cmd.Start() to succeed with canceled ctx, got %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("cmd.Wait() failed: %v", err)
	}
}

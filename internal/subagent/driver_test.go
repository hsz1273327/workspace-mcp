package subagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

type stubDriver struct {
	name   string
	binary string
	args   []string
	parsed ParsedOutput
}

func (s *stubDriver) Name() string   { return s.name }
func (s *stubDriver) Binary() string { return s.binary }
func (s *stubDriver) BuildArgs(_ RunRequest, _ DriverBuildOptions) ([]string, error) {
	return append([]string(nil), s.args...), nil
}
func (s *stubDriver) ParseOutput(_ []byte) ParsedOutput {
	return s.parsed
}

func TestPiDriverAndFormatParsedSummary(t *testing.T) {
	drv := NewPiDriver("")
	if drv.Name() != "pi" {
		t.Fatalf("expected driver name pi, got %q", drv.Name())
	}
	if drv.Binary() != "pi" {
		t.Fatalf("expected default binary pi, got %q", drv.Binary())
	}

	args, err := drv.BuildArgs(RunRequest{
		Mode:   ModeReview,
		Prompt: "audit this diff",
	}, DriverBuildOptions{
		DefaultProvider: "openai",
		DefaultModel:    "gpt-5",
		ReviewProvider:  "anthropic",
		ReviewModel:     "claude-sonnet",
	})
	if err != nil {
		t.Fatalf("BuildArgs(review): %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--mode json", "--tools " + ReadOnlyPiTools, "--no-session", "--provider anthropic", "--model claude-sonnet"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in args %q", want, joined)
		}
	}

	summary := FormatParsedSummary(ParsedOutput{
		SessionID:    "sess-1",
		StopReason:   "stop",
		ToolCalls:    []string{"read", "grep", "read"},
		ErrorMessage: "warn",
		FinalText:    "all good",
	})
	for _, want := range []string{
		"Session ID: sess-1",
		"Stop Reason: stop",
		"Tool Calls: read, grep",
		"Error: warn",
		"Final Output:\nall good",
	} {
		if !strings.Contains(summary, want) {
			t.Fatalf("expected %q in summary:\n%s", want, summary)
		}
	}
}

func TestEngineFormatSummaryAndPrepareCommandUseActiveDriver(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:     true,
		Runtime:     "docker",
		DockerImage: "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.driver = &stubDriver{
		name:   "custom",
		binary: "custom-cli",
		args:   []string{"--custom-flag", "alpha"},
		parsed: ParsedOutput{
			SessionID:  "custom-sess",
			StopReason: "done",
			ToolCalls:  []string{"edit"},
			FinalText:  "custom driver output",
		},
	}

	got := eng.FormatSummary([]byte("ignored raw bytes"))
	for _, want := range []string{"Session ID: custom-sess", "Stop Reason: done", "Tool Calls: edit", "custom driver output"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in Engine.FormatSummary output:\n%s", want, got)
		}
	}

	piArgs, err := eng.BuildPiArgs(RunRequest{Mode: ModeReview, WorkDir: repoDir, Prompt: "review"})
	if err != nil {
		t.Fatalf("BuildPiArgs(custom driver): %v", err)
	}
	if strings.Join(piArgs, " ") != "--custom-flag alpha" {
		t.Fatalf("expected BuildPiArgs to delegate to activeDriver, got %v", piArgs)
	}

	pc, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "review",
	})
	if err != nil {
		t.Fatalf("PrepareCommand(custom driver): %v", err)
	}
	defer pc.Release()
	cmdArgs := strings.Join(pc.Cmd.Args, " ")
	for _, want := range []string{"--entrypoint custom-cli", "--custom-flag alpha"} {
		if !strings.Contains(cmdArgs, want) {
			t.Fatalf("expected %q in docker args %q", want, cmdArgs)
		}
	}
}

func TestEngineRunAndPrepareCommandRaceWithBeginShutdownAndDrain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	// Fake CLI that sleeps until signaled so Drain must cancel and wait for it.
	fakeBin := filepath.Join(t.TempDir(), "fake-pi")
	startedMarker := filepath.Join(t.TempDir(), "started")
	script := "#!/bin/sh\necho started > " + startedMarker + "\nsleep 30\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-pi: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         fakeBin,
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if eng.Name() != "subagent" {
		t.Fatalf("expected Name()=subagent, got %q", eng.Name())
	}

	runDone := make(chan struct{}, 1)
	go func() {
		_, _ = eng.Run(context.Background(), RunRequest{
			Mode:    ModeReview,
			WorkDir: repoDir,
			Prompt:  "audit",
		})
		runDone <- struct{}{}
	}()

	// Wait briefly for the real Engine.Run process to start (or exit if Landlock unsupported).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(startedMarker); statErr == nil {
			break
		}
		select {
		case <-runDone:
			goto afterStart
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
afterStart:
	drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to return true after canceling in-flight Engine.Run")
	}

	// New runs must be rejected after BeginShutdown/Drain.
	if _, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "should be rejected",
	}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected shutting down error from PrepareCommand, got %v", err)
	}
	if _, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "should be rejected",
	}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected shutting down error from Run, got %v", err)
	}
}

func TestEngineConcurrentPrepareCommandAndDrain(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:     true,
		Runtime:     "docker",
		DockerImage: "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pc, prepErr := eng.PrepareCommand(context.Background(), RunRequest{
				Mode:    ModeReview,
				WorkDir: repoDir,
				Prompt:  "concurrent review",
			})
			if prepErr == nil {
				time.Sleep(10 * time.Millisecond)
				pc.Release()
			}
		}()
	}

	time.Sleep(5 * time.Millisecond)
	drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to wait for concurrent PrepareCommand releases and return true")
	}
	wg.Wait()
}

func TestEngineDrainReturnsFalseOnTimeout(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:     true,
		Runtime:     "docker",
		DockerImage: "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	pc, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "never released before timeout",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	defer pc.Release()

	drainCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to return false when active PreparedCommand is not released before ctx expires")
	}
}

func TestEngineDrainDockerContainerFailureAndRetry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "rm-attempts")
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	// First `docker rm -f` fails; second succeeds.
	script := `#!/bin/sh
if [ "$1" = "rm" ]; then
  if [ ! -f "` + stateFile + `" ]; then
    echo 1 > "` + stateFile + `"
    echo "simulated daemon error" >&2
    exit 1
  fi
  echo 2 >> "` + stateFile + `"
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, tmpDir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.mu.Lock()
	eng.containers["ws-subagent-dispatch-test"] = &managedContainer{
		name:     "ws-subagent-dispatch-test",
		repoRoot: tmpDir,
		running:  true,
	}
	eng.mu.Unlock()

	// First Drain must return false and retain the failed container for retry.
	if eng.Drain(context.Background()) {
		t.Fatalf("expected Drain to return false when docker rm -f fails")
	}
	eng.mu.Lock()
	_, stillTracked := eng.containers["ws-subagent-dispatch-test"]
	eng.mu.Unlock()
	if !stillTracked {
		t.Fatalf("expected failed container to remain tracked in e.containers for retry")
	}

	// Second Drain retries and succeeds, clearing e.containers.
	if !eng.Drain(context.Background()) {
		t.Fatalf("expected second Drain retry to succeed and return true")
	}
	eng.mu.Lock()
	remaining := len(eng.containers)
	eng.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected e.containers to be empty after successful retry, got %d", remaining)
	}
}

func TestEngineDrainDockerContainerTimeoutThenRetry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	tmpDir := t.TempDir()
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, tmpDir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.mu.Lock()
	eng.containers["ws-subagent-dispatch-timeout"] = &managedContainer{
		name:     "ws-subagent-dispatch-timeout",
		repoRoot: tmpDir,
		running:  true,
	}
	eng.mu.Unlock()

	// Already-canceled context must return false without deleting the tracked container.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if eng.Drain(canceledCtx) {
		t.Fatalf("expected Drain with canceled ctx to return false")
	}
	eng.mu.Lock()
	_, stillTracked := eng.containers["ws-subagent-dispatch-timeout"]
	eng.mu.Unlock()
	if !stillTracked {
		t.Fatalf("expected container to remain tracked after canceled Drain")
	}

	// Subsequent Drain with fresh context removes the container and returns true.
	if !eng.Drain(context.Background()) {
		t.Fatalf("expected subsequent Drain retry with valid ctx to return true")
	}
	eng.mu.Lock()
	remaining := len(eng.containers)
	eng.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected e.containers to be empty after retry, got %d", remaining)
	}
}

func TestEngineCancelActiveRunsPreventsPreStartLaunchAndIsNonBlocking(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	// Fake docker binary that sleeps on rm -f so any synchronous docker teardown inside
	// CancelActiveRuns would fail the latency assertion.
	fakeDocker := filepath.Join(t.TempDir(), "fake-docker")
	script := "#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then sleep 2; fi\nexit 0\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	pc, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "early cancel test",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	defer pc.Release()

	start := time.Now()
	eng.CancelActiveRuns()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected CancelActiveRuns to be non-blocking, took %v", elapsed)
	}

	// Calling Cmd.Start after CancelActiveRuns must fail closed without spawning the process.
	if err := pc.Cmd.Start(); err == nil {
		_ = pc.Cmd.Process.Kill()
		_ = pc.Cmd.Wait()
		t.Fatalf("expected Cmd.Start to fail after CancelActiveRuns canceled prepared context")
	}

	pc.Release()
	if !eng.Drain(context.Background()) {
		t.Fatalf("expected Drain to return true after canceled PreparedCommand released")
	}
}

func TestEngineDrainTimeoutStillCleansUpManagedContainers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	fakeDocker := filepath.Join(t.TempDir(), "fake-docker")
	if err := os.WriteFile(fakeDocker, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pc, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "stuck run",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	defer pc.Release()

	eng.mu.Lock()
	eng.containers["ws-subagent-dispatch-stuck"] = &managedContainer{
		name:     "ws-subagent-dispatch-stuck",
		repoRoot: repoDir,
		running:  true,
	}
	eng.mu.Unlock()

	drainCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to return false when active run times out")
	}

	eng.mu.Lock()
	remaining := len(eng.containers)
	eng.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected best-effort container cleanup on Drain timeout, still tracked: %d", remaining)
	}
}

func TestEngineDrainDockerNoSuchContainerAndPartialFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	tmpDir := t.TempDir()
	flakyFlag := filepath.Join(tmpDir, "flaky-tried")
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := `#!/bin/sh
if [ "$1" = "rm" ]; then
  target="$3"
  if [ "$target" = "ws-gone" ]; then
    echo "Error response from daemon: No such container: ws-gone" >&2
    exit 1
  fi
  if [ "$target" = "ws-flaky" ]; then
    if [ ! -f "` + flakyFlag + `" ]; then
      echo 1 > "` + flakyFlag + `"
      echo "simulated transient daemon error" >&2
      exit 1
    fi
    exit 0
  fi
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, tmpDir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.mu.Lock()
	eng.containers["ws-gone"] = &managedContainer{name: "ws-gone", repoRoot: tmpDir, running: true}
	eng.containers["ws-flaky"] = &managedContainer{name: "ws-flaky", repoRoot: tmpDir, running: true}
	eng.mu.Unlock()

	// First Drain: ws-gone is pruned as already removed; ws-flaky fails and is retained.
	if eng.Drain(context.Background()) {
		t.Fatalf("expected Drain to return false when ws-flaky fails removal")
	}
	eng.mu.Lock()
	_, goneStillTracked := eng.containers["ws-gone"]
	_, flakyStillTracked := eng.containers["ws-flaky"]
	eng.mu.Unlock()
	if goneStillTracked {
		t.Fatalf("expected No such container entry ws-gone to be pruned as already removed")
	}
	if !flakyStillTracked {
		t.Fatalf("expected transient failure entry ws-flaky to remain tracked for retry")
	}

	// Second Drain: ws-flaky retry succeeds and Drain returns true.
	if !eng.Drain(context.Background()) {
		t.Fatalf("expected second Drain retry to succeed and return true")
	}
	eng.mu.Lock()
	remaining := len(eng.containers)
	eng.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected e.containers to be empty after retry, got %d", remaining)
	}
}

func TestEngineDrainInterruptsBlockedDockerPrepare(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	tmpDir := t.TempDir()
	startedMarker := filepath.Join(tmpDir, "inspect-started")
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := `#!/bin/sh
if [ "$1" = "inspect" ]; then
  echo started > "` + startedMarker + `"
  exec sleep 30
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	prepErrCh := make(chan error, 1)
	go func() {
		_, prepErr := eng.PrepareCommand(context.Background(), RunRequest{
			Mode:    ModeDispatch,
			WorkDir: repoDir,
			Prompt:  "slow docker prepare",
		})
		prepErrCh <- prepErr
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(startedMarker); statErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, statErr := os.Stat(startedMarker); statErr != nil {
		t.Fatalf("fake docker inspect did not start in time")
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to interrupt blocked Docker prepare and return true")
	}
	if prepErr := <-prepErrCh; prepErr == nil {
		t.Fatalf("expected blocked PrepareCommand to fail after Drain canceled it")
	}
}

func TestEngineDrainPropagatesCancelToAsyncPreparedCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	tmpDir := t.TempDir()
	startedMarker := filepath.Join(tmpDir, "run-started")
	rmMarker := filepath.Join(tmpDir, "rm-called")
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := `#!/bin/sh
if [ "$1" = "run" ]; then
  echo started > "` + startedMarker + `"
  exec sleep 30
fi
if [ "$1" = "rm" ]; then
  echo rm > "` + rmMarker + `"
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Use non-cancelable context.Background() to simulate an external BG task where
	// Engine.Drain() is called without task manager canceling taskCtx first.
	pc, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "async review run",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	if err := pc.Cmd.Start(); err != nil {
		pc.Release()
		t.Fatalf("Cmd.Start: %v", err)
	}
	go func() {
		_ = pc.Cmd.Wait()
		pc.MarkReaped()
		pc.Release()
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(startedMarker); statErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, statErr := os.Stat(startedMarker); statErr != nil {
		t.Fatalf("fake docker run did not start in time")
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to cancel async PreparedCommand via Cmd.Cancel and return true")
	}
	if _, statErr := os.Stat(rmMarker); statErr != nil {
		t.Fatalf("expected pc.Cancel to invoke docker rm -f on async cancel, marker missing: %v", statErr)
	}
}

func TestEngineDrainRespectsContextWhenContainerLockHeld(t *testing.T) {
	tmpDir := t.TempDir()
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:     true,
		Runtime:     "docker",
		DockerImage: "example/subagent:test",
	}, tmpDir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.mu.Lock()
	eng.containers["ws-held"] = &managedContainer{name: "ws-held", repoRoot: tmpDir, running: true}
	eng.mu.Unlock()

	unlock, err := eng.lockContainers(context.Background())
	if err != nil {
		t.Fatalf("lockContainers: %v", err)
	}
	defer unlock()

	start := time.Now()
	drainCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	runsDrained, containersCleaned := eng.DrainDetailed(drainCtx)
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("expected DrainDetailed to respect ctx when container lock is held, took %v", elapsed)
	}
	if !runsDrained {
		t.Fatalf("expected runsDrained=true when no active runs exist")
	}
	if containersCleaned {
		t.Fatalf("expected containersCleaned=false when container lock timed out")
	}
}

func TestEnginePreparedCommandCancelPreservesCleanExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	tmpDir := t.TempDir()
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := `#!/bin/sh
if [ "$1" = "run" ]; then
  echo done
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc, err := eng.PrepareCommand(ctx, RunRequest{
		Mode:    ModeReview,
		WorkDir: repoDir,
		Prompt:  "fast clean exit",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	defer pc.Release()

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = stdoutR.Close() }()
	pc.Cmd.Stdout = stdoutW

	if err := pc.Cmd.Start(); err != nil {
		_ = stdoutW.Close()
		t.Fatalf("Cmd.Start: %v", err)
	}
	_ = stdoutW.Close()
	// Wait deterministically for the child to close stdout upon process exit,
	// and on Linux confirm the process has transitioned to zombie state before canceling ctx.
	if _, err := io.ReadAll(stdoutR); err != nil {
		t.Fatalf("read child stdout: %v", err)
	}
	if runtime.GOOS == "linux" && pc.Cmd.Process != nil {
		statPath := fmt.Sprintf("/proc/%d/stat", pc.Cmd.Process.Pid)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if data, readErr := os.ReadFile(statPath); readErr == nil && strings.Contains(string(data), ") Z ") {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	cancel()
	time.Sleep(50 * time.Millisecond)

	waitErr := pc.Cmd.Wait()
	pc.MarkReaped()
	if waitErr != nil {
		t.Fatalf("expected clean exit-0 to remain nil even when ctx canceled before Wait, got: %v", waitErr)
	}
}

func TestEngineDrainDetailedCtxExpiryRechecksActiveCount(t *testing.T) {
	wsRoot := t.TempDir()
	eng, err := NewEngine(config.SubagentConfig{
		Enabled: true,
		Runtime: "direct",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Case 1: Active run unregisters synchronously during CancelActiveRuns;
	// even with an already-canceled ctx, DrainDetailed must report runsDrained=true.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	var unregFast func()
	unregFast, err = eng.registerActiveRun(func() {
		if unregFast != nil {
			unregFast()
		}
	})
	if err != nil {
		t.Fatalf("registerActiveRun(fast): %v", err)
	}
	runsDrained, containersCleaned := eng.DrainDetailed(canceledCtx)
	if !runsDrained || !containersCleaned {
		t.Fatalf("expected fast-path drain with 0 active runs to report (true, true), got (%v, %v)", runsDrained, containersCleaned)
	}

	// Case 2: Active run finishes cleanly before ctx expires and unblocks DrainDetailed via activeZeroCh.
	eng2, err := NewEngine(config.SubagentConfig{
		Enabled: true,
		Runtime: "direct",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine(eng2): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	unreg, err := eng2.registerActiveRun(func() {})
	if err != nil {
		t.Fatalf("registerActiveRun(recheck): %v", err)
	}
	go func() {
		time.Sleep(10 * time.Millisecond)
		unreg()
	}()

	runsDrained, containersCleaned = eng2.DrainDetailed(ctx)
	if !runsDrained || !containersCleaned {
		t.Fatalf("expected drain to report (true, true) when active run completes before ctx expires, got (%v, %v)", runsDrained, containersCleaned)
	}
}

func TestEnsureDispatchDockerContainerCanceledInspectDoesNotRemoveSharedContainer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	tmpDir := t.TempDir()
	rmMarker := filepath.Join(tmpDir, "rm-called")
	runMarker := filepath.Join(tmpDir, "run-called")
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := `#!/bin/sh
if [ "$1" = "inspect" ]; then
  sleep 30
fi
if [ "$1" = "rm" ]; then
  echo rm > "` + rmMarker + `"
  exit 0
fi
if [ "$1" = "run" ]; then
  echo run > "` + runMarker + `"
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err = eng.ensureDispatchDockerContainer(ctx, "ws-subagent-shared", repoDir, os.Environ())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from canceled inspect, got %v", err)
	}
	if _, statErr := os.Stat(rmMarker); statErr == nil {
		t.Fatalf("canceled docker inspect must not fall through to docker rm -f on shared container")
	}
	if _, statErr := os.Stat(runMarker); statErr == nil {
		t.Fatalf("canceled docker inspect must not fall through to docker run")
	}
}

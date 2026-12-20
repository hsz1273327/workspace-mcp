//go:build unix

package procutil

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestConfigureProcessGroupLeaderExitWithLingeringChild(t *testing.T) {
	//Why: When a command leader exits 0 while a lingering child remains in its PGID,
	// cancelling ctx during the natural-exit race must still let cmd.Wait() return nil
	// (not context.Canceled or "exec: canceling Cmd") because cmd.Cancel maps nil/ESRCH
	// to os.ErrProcessDone.
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 1 >/dev/null 2>&1 </dev/null & exit 0")
		ConfigureProcessGroup(cmd)
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatalf("start: %v", err)
		}
		// Wait deterministically until the leader has exited (still un-reaped zombie)
		// while the child still holds the PGID, then trigger ctx cancellation.
		if !WaitBeforeReap(cmd) {
			time.Sleep(30 * time.Millisecond)
		}
		cancel()
		err := cmd.Wait()
		if err != nil {
			t.Fatalf("iter %d: expected nil Wait() error after leader exited 0, got: %v", i, err)
		}
	}
}

func TestConfigureProcessGroupNaturalExitRace(t *testing.T) {
	for i := 0; i < 10; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(ctx, "sh", "-c", "exit 0")
		ConfigureProcessGroup(cmd)
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatalf("start: %v", err)
		}
		if !WaitBeforeReap(cmd) {
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("iter %d: expected nil Wait() error on natural exit race, got: %v", i, err)
		}
	}
}

func TestConfigureProcessGroupConcurrentNaturalExitVsCancel(t *testing.T) {
	//Why: Stress concurrent natural exit vs ctx cancellation under -race to verify
	// that wrapped cmd.Cancel stays synchronized with os.Process.Wait without races.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "-c", "exit 0")
			ConfigureProcessGroup(cmd)
			if err := cmd.Start(); err != nil {
				t.Errorf("start: %v", err)
				return
			}
			go func() {
				time.Sleep(time.Millisecond)
				cancel()
			}()
			_ = cmd.Wait()
			_ = KillProcessGroup(cmd, syscall.SIGKILL)
		}()
	}
	wg.Wait()
}

func TestConfigureProcessGroupPreservesWaitDelayAndCancelOptOut(t *testing.T) {
	// Nil-safe.
	ConfigureProcessGroup(nil)

	// Pre-set non-zero WaitDelay must be preserved; cmd.Cancel == nil opt-out preserved.
	plain := exec.Command("true")
	plain.WaitDelay = 7 * time.Second
	ConfigureProcessGroup(plain)
	if !plain.SysProcAttr.Setpgid {
		t.Fatalf("expected Setpgid=true")
	}
	if plain.WaitDelay != 7*time.Second {
		t.Fatalf("WaitDelay = %v, want 7s", plain.WaitDelay)
	}
	if plain.Cancel != nil {
		t.Fatalf("expected cmd.Cancel to stay nil when opting out of CommandContext")
	}

	// Zero WaitDelay gets bounded default; CommandContext gets non-nil Cancel.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctxCmd := exec.CommandContext(ctx, "true")
	ConfigureProcessGroup(ctxCmd)
	if ctxCmd.WaitDelay != defaultCmdWaitDelay {
		t.Fatalf("WaitDelay = %v, want %v", ctxCmd.WaitDelay, defaultCmdWaitDelay)
	}
	if ctxCmd.Cancel == nil {
		t.Fatalf("expected non-nil Cancel for CommandContext")
	}
}

func TestKillProcessGroupGuardsAndErrors(t *testing.T) {
	cmd := exec.Command("true")
	// Non-positive signal must fail closed.
	if err := KillProcessGroup(cmd, 0); err == nil {
		t.Fatalf("expected error for sig=0")
	}
	if err := KillProcessGroup(cmd, -1); err == nil {
		t.Fatalf("expected error for sig=-1")
	}
	// Nil / unstarted command returns os.ErrProcessDone.
	if err := KillProcessGroup(nil, syscall.SIGKILL); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("KillProcessGroup(nil) = %v, want os.ErrProcessDone", err)
	}
	if err := KillProcessGroup(cmd, syscall.SIGKILL); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("KillProcessGroup(unstarted) = %v, want os.ErrProcessDone", err)
	}
	// Non-ESRCH error propagation: signaling an invalid signal number (> max) returns EINVAL.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	live := exec.CommandContext(ctx, "sleep", "10")
	ConfigureProcessGroup(live)
	if err := live.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() {
		_ = KillProcessGroup(live, syscall.SIGKILL)
		_ = live.Wait()
	}()
	if err := KillProcessGroup(live, syscall.Signal(99999)); err == nil || errors.Is(err, syscall.ESRCH) || errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("expected non-ESRCH error for invalid signal 99999, got: %v", err)
	}

	// After a process exits cleanly and is reaped, KillProcessGroup must return os.ErrProcessDone.
	doneCmd := exec.Command("sh", "-c", "exit 0")
	ConfigureProcessGroup(doneCmd)
	if err := doneCmd.Run(); err != nil {
		t.Fatalf("run doneCmd: %v", err)
	}
	if err := KillProcessGroup(doneCmd, syscall.SIGKILL); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("KillProcessGroup(exited) = %v, want os.ErrProcessDone", err)
	}
}

func TestKillTaggedProcessesFailClosed(t *testing.T) {
	if n := KillTaggedProcesses("", "tag", syscall.SIGKILL); n != 0 {
		t.Fatalf("empty envKey returned %d, want 0", n)
	}
	if n := KillTaggedProcesses("KEY", "", syscall.SIGKILL); n != 0 {
		t.Fatalf("empty tagValue returned %d, want 0", n)
	}
	if n := KillTaggedProcesses("KEY", "VAL", 0); n != 0 {
		t.Fatalf("sig=0 returned %d, want 0", n)
	}
	if n := KillTaggedProcesses("KEY", "VAL", -9); n != 0 {
		t.Fatalf("sig=-9 returned %d, want 0", n)
	}
}

func TestKillTaggedProcessesKillsDetachedChild(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only /proc tagged descendant sweep")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}
	envKey := "WORKSPACE_MCP_PROCUTIL_TEST_TAG"
	tagVal := "tag-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	pidFile := filepath.Join(t.TempDir(), "detached.pid")

	cmd := exec.Command("sh", "-c", `setsid sh -c 'echo $$ > "$1"; sleep 30' _ "$1" </dev/null >/dev/null 2>&1 &`, "_", pidFile)
	cmd.Env = append(os.Environ(), envKey+"="+tagVal)
	if err := cmd.Run(); err != nil {
		t.Fatalf("spawn detached child: %v", err)
	}

	var childPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if p, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && p > 1 {
				childPID = p
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatal("detached child PID was not recorded")
	}
	t.Cleanup(func() {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
	})

	killed := KillTaggedProcesses(envKey, tagVal, syscall.SIGKILL)
	if killed < 1 {
		t.Fatalf("expected KillTaggedProcesses to signal >= 1 process, got %d", killed)
	}
}

func TestExtractExitCode(t *testing.T) {
	if got := ExtractExitCode(nil, nil); got != 0 {
		t.Fatalf("ExtractExitCode(nil, nil) = %d, want 0", got)
	}
	if got := ExtractExitCode(nil, errors.New("boom")); got != -1 {
		t.Fatalf("ExtractExitCode(nil, boom) = %d, want -1", got)
	}
	failCmd := exec.Command("sh", "-c", "exit 42")
	failErr := failCmd.Run()
	if got := ExtractExitCode(failCmd, failErr); got != 42 {
		t.Fatalf("ExtractExitCode(exit 42) = %d, want 42", got)
	}

	// Leader exits 0 while a child holds stdout pipe open -> Wait returns exec.ErrWaitDelay,
	// but ProcessState.ExitCode() is 0.
	var buf bytes.Buffer
	delayCmd := exec.Command("sh", "-c", "sleep 10 & exit 0")
	delayCmd.Stdout = &buf
	delayCmd.WaitDelay = 80 * time.Millisecond
	ConfigureProcessGroup(delayCmd)
	waitErr := delayCmd.Run()
	if !errors.Is(waitErr, exec.ErrWaitDelay) {
		t.Fatalf("expected exec.ErrWaitDelay, got %v", waitErr)
	}
	if got := ExtractExitCode(delayCmd, waitErr); got != 0 {
		t.Fatalf("ExtractExitCode(ErrWaitDelay with exit 0) = %d, want 0", got)
	}
}

func TestReapGuardNilSafetyAndConcurrency(t *testing.T) {
	var nilGuard *ReapGuard
	nilGuard.MarkReaped()
	if nilGuard.IsReaped() {
		t.Fatalf("nil ReapGuard.IsReaped() = true, want false")
	}
	nilCalled := false
	if !nilGuard.DoIfNotReaped(func() { nilCalled = true }) || !nilCalled {
		t.Fatalf("nil ReapGuard.DoIfNotReaped should invoke fn")
	}

	g := &ReapGuard{}
	if g.IsReaped() {
		t.Fatalf("initial IsReaped() = true, want false")
	}
	called := false
	if !g.DoIfNotReaped(func() { called = true }) || !called {
		t.Fatalf("DoIfNotReaped before MarkReaped should run fn")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				g.MarkReaped()
			} else {
				_ = g.IsReaped()
				g.DoIfNotReaped(func() {})
			}
		}(i)
	}
	wg.Wait()
	if !g.IsReaped() {
		t.Fatalf("expected IsReaped() = true after concurrent MarkReaped")
	}
	calledAfter := false
	if g.DoIfNotReaped(func() { calledAfter = true }) || calledAfter {
		t.Fatalf("DoIfNotReaped after MarkReaped must not run fn")
	}
}

func TestRunWithContextKillsProcessGroupOnTimeout(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30 >/dev/null 2>&1 </dev/null & echo $! > \"$1\"; wait", "sh", pidFile)
	err := RunWithContext(ctx, cmd)
	if err == nil {
		t.Fatalf("expected timeout error from RunWithContext, got nil")
	}
	raw, readErr := os.ReadFile(pidFile)
	if readErr != nil {
		t.Fatalf("read child pid file: %v", readErr)
	}
	childPID, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if parseErr != nil || childPID <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(raw), parseErr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if killErr := syscall.Kill(childPID, 0); errors.Is(killErr, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = syscall.Kill(childPID, syscall.SIGKILL)
	t.Fatalf("descendant pid %d survived RunWithContext timeout", childPID)
}

func TestWaitWithContextNilCmdAndPreCanceledRun(t *testing.T) {
	if err, timedOut := WaitWithContext(context.Background(), nil, nil, nil); err == nil || timedOut {
		t.Fatalf("WaitWithContext(nil) = (%v, %v), want (non-nil error, false)", err, timedOut)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cmd := exec.CommandContext(ctx, "sleep", "5")
	if err := RunWithContext(ctx, cmd); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunWithContext(pre-canceled) = %v, want context.Canceled", err)
	}
}

func TestOutputWithContextCapsStderr(t *testing.T) {
	// Emit 128 KiB to stderr and exit non-zero; ExitError.Stderr must be capped
	// around 2*defaultOutputStderrCap with the omission marker rather than unbounded.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", "head -c 131072 /dev/zero | tr '\\0' 'x' >&2; exit 2")
	_, err := OutputWithContext(ctx, cmd)
	if err == nil {
		t.Fatalf("expected non-zero exit error from OutputWithContext")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *exec.ExitError, got %T: %v", err, err)
	}
	if !bytes.Contains(exitErr.Stderr, []byte("... omitting ")) {
		t.Fatalf("expected capped ExitError.Stderr to contain omission marker, len=%d", len(exitErr.Stderr))
	}
	if len(exitErr.Stderr) > 2*defaultOutputStderrCap+128 {
		t.Fatalf("ExitError.Stderr length %d exceeded bounded cap %d", len(exitErr.Stderr), 2*defaultOutputStderrCap+128)
	}
}

func TestPinProcessGroupNilSafeAndIdempotentClose(t *testing.T) {
	var nilPin *ProcessGroupPin
	nilPin.Close()
	if pin := PinProcessGroup(nil); pin != nil {
		t.Fatalf("PinProcessGroup(nil) = %v, want nil", pin)
	}
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	pin := PinProcessGroup(cmd)
	_ = cmd.Wait()
	pin.Close()
	pin.Close()
	if postPin := PinProcessGroup(cmd); postPin != nil || postPin.Pinned() {
		postPin.Close()
		t.Fatalf("expected PinProcessGroup(reaped cmd) to return nil")
	}
}

func TestConfigureProcessGroupCancelKillsDescendant(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30 & echo $! > "+pidFile+"; wait")
	ConfigureProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	// Wait briefly for child PID file.
	deadline := time.Now().Add(2 * time.Second)
	var childPID int
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(pidFile)
		if err == nil && len(strings.TrimSpace(string(b))) > 0 {
			if n, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && n > 1 {
				childPID = n
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = cmd.Wait()
	if childPID <= 1 {
		t.Fatalf("failed to capture descendant pid")
	}
	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if err := syscall.Kill(childPID, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(childPID, syscall.SIGKILL)
	t.Fatalf("descendant pid %d survived ConfigureProcessGroup context cancellation", childPID)
}

func TestWaitWithContextCleanExitWithExpiredContextNotTimedOut(t *testing.T) {
	// Run a fast exit-0 command and race with an already-expired deadline context.
	// Even if select picks ctx.Done(), waitErr is nil so timedOut must remain false.
	for i := 0; i < 20; i++ {
		cmd := exec.Command("sh", "-c", "exit 0")
		ConfigureManagedProcessGroup(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		// Give the trivial process a brief moment to finish before passing an expired context.
		time.Sleep(15 * time.Millisecond)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		waitErr, timedOut := WaitWithContext(ctx, cmd, nil, nil)
		cancel()
		if waitErr == nil && timedOut {
			t.Fatalf("WaitWithContext returned (nil, true) on clean exit with expired deadline")
		}
	}
}

func TestWaitWithContextErrWaitDelayCleanExitNotTimedOut(t *testing.T) {
	// Leader exits 0 immediately while a background child keeps stdout open;
	// WaitDelay expires after the context deadline elapses, producing ErrWaitDelay
	// with exit code 0. WaitWithContext must not report timedOut=true.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	var stdout bytes.Buffer
	cmd := exec.Command("sh", "-c", "(sleep 5) & exit 0")
	cmd.Stdout = &stdout
	cmd.WaitDelay = 250 * time.Millisecond
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitErr, timedOut := WaitWithContext(ctx, cmd, nil, nil)
	if timedOut {
		t.Fatalf("WaitWithContext returned timedOut=true for leader exit-0 with lingering stdout (waitErr=%v)", waitErr)
	}
	if code := ExtractExitCode(cmd, waitErr); code != 0 {
		t.Fatalf("ExtractExitCode = %d, want 0 (waitErr=%v)", code, waitErr)
	}
}

func TestWaitWithContextFallsBackToProcessKillWhenPGIDUnavailable(t *testing.T) {
	// Start child WITHOUT Setpgid so its PID is not a process group leader;
	// KillProcessGroup returns ESRCH, and WaitWithContext must still terminate
	// it via KillProcessGroupOrProcess -> cmd.Process.Kill() without hanging.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	start := time.Now()
	_, timedOut := WaitWithContext(ctx, cmd, nil, nil)
	elapsed := time.Since(start)
	if !timedOut {
		t.Fatalf("expected timedOut=true when child without own PGID times out")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("WaitWithContext took %v, expected prompt fallback kill", elapsed)
	}
}

func TestKillProcessGroupOrProcessRejectsZeroSignal(t *testing.T) {
	cmd := exec.Command("sleep", "5")
	ConfigureProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		KillProcessGroupOrProcess(cmd, syscall.SIGKILL)
		_ = cmd.Wait()
	}()

	KillProcessGroupOrProcess(cmd, 0)
	KillProcessGroupOrProcess(cmd, -1)

	// Process must still be alive because sig<=0 must fail closed instead of falling back to SIGKILL.
	if err := syscall.Kill(cmd.Process.Pid, 0); err != nil {
		t.Fatalf("expected process to remain alive after sig<=0, got %v", err)
	}
}

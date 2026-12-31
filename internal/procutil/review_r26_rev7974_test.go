//go:build unix

package procutil

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConfigureManagedProcessGroupDisablesWatchCtxForCommandContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "sleep", "5")
	cmd.WaitDelay = 200 * time.Millisecond
	ConfigureManagedProcessGroup(cmd)
	if cmd.Cancel != nil {
		t.Fatal("expected cmd.Cancel to be nil after ConfigureManagedProcessGroup")
	}
	if cmd.WaitDelay != 0 {
		t.Fatalf("cmd.WaitDelay = %v, want 0 so os/exec watchCtx cannot issue unguarded Process.Kill", cmd.WaitDelay)
	}

	// CommandContext with pre-cleared cmd.Cancel must also zero WaitDelay so watchCtx cannot start.
	preCleared := exec.CommandContext(ctx, "sleep", "5")
	preCleared.Cancel = nil
	preCleared.WaitDelay = 200 * time.Millisecond
	ConfigureManagedProcessGroup(preCleared)
	if preCleared.Cancel != nil {
		t.Fatal("expected preCleared cmd.Cancel to remain nil")
	}
	if preCleared.WaitDelay != 0 {
		t.Fatalf("preCleared cmd.WaitDelay = %v, want 0 so os/exec watchCtx cannot start", preCleared.WaitDelay)
	}

	// Behavioral check: start pre-cleared-Cancel CommandContext cmd, cancel ctx,
	// and verify os/exec watchCtx does NOT kill the child after the original
	// WaitDelay (40ms) elapses — the child must actually survive 150ms and write
	// its marker output (unlike syscall.Kill(pid, 0), which falsely succeeds on
	// unreaped zombies killed by watchCtx).
	var stdout bytes.Buffer
	behCtx, behCancel := context.WithCancel(context.Background())
	defer behCancel()
	behCmd := exec.CommandContext(behCtx, "sh", "-c", "sleep 0.15; printf alive")
	behCmd.Stdout = &stdout
	behCmd.Cancel = nil
	behCmd.WaitDelay = 40 * time.Millisecond
	ConfigureManagedProcessGroup(behCmd)
	if err := behCmd.Start(); err != nil {
		t.Fatalf("behCmd.Start: %v", err)
	}
	behCancel()
	if err := behCmd.Wait(); err != nil {
		t.Fatalf("expected pre-cleared-Cancel CommandContext child to survive past 40ms WaitDelay without watchCtx kill, got Wait()=%v", err)
	}
	if got := stdout.String(); got != "alive" {
		t.Fatalf("stdout = %q, want %q (proving child stayed alive past original WaitDelay)", got, "alive")
	}

	// Verify fail-closed reflection helper for missing/unexpected ctx field layouts.
	if !cmdCtxFieldHasContext(reflect.Value{}) {
		t.Fatal("cmdCtxFieldHasContext(invalid) = false, want true (fail closed)")
	}
	if !cmdCtxFieldHasContext(reflect.ValueOf(struct{}{})) {
		t.Fatal("cmdCtxFieldHasContext(concrete struct) = false, want true (fail closed)")
	}
	var nilPtr *int
	if cmdCtxFieldHasContext(reflect.ValueOf(nilPtr)) {
		t.Fatal("cmdCtxFieldHasContext(nil ptr) = true, want false")
	}
	v := 1
	if !cmdCtxFieldHasContext(reflect.ValueOf(&v)) {
		t.Fatal("cmdCtxFieldHasContext(non-nil ptr) = false, want true")
	}

	// Plain exec.Command has cmd.ctx == nil and keeps the bounded default WaitDelay.
	plain := exec.Command("sleep", "5")
	ConfigureManagedProcessGroup(plain)
	if plain.Cancel != nil {
		t.Fatal("expected plain cmd.Cancel to be nil")
	}
	if plain.WaitDelay != defaultCmdWaitDelay {
		t.Fatalf("plain cmd.WaitDelay = %v, want %v", plain.WaitDelay, defaultCmdWaitDelay)
	}
}

func TestWaitWithContextBoundsWaitWhenFallbackKillFails(t *testing.T) {
	origWait := waitBeforeReapInWaitFn
	origSafe := osProcessKillSafeAfterReapFn
	origHandle := processHasKernelHandleFn
	origFallback := processKillFallbackFn
	defer func() {
		waitBeforeReapInWaitFn = origWait
		osProcessKillSafeAfterReapFn = origSafe
		processHasKernelHandleFn = origHandle
		processKillFallbackFn = origFallback
	}()

	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool { return false }
	osProcessKillSafeAfterReapFn = func() bool { return true }
	processHasKernelHandleFn = func(_ *exec.Cmd) bool { return true }
	fallbackErr := errors.New("simulated EPERM")
	processKillFallbackFn = func(_ *exec.Cmd) error { return fallbackErr }

	cmd := exec.Command("sleep", "30")
	cmd.WaitDelay = 120 * time.Millisecond
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	guard := &ReapGuard{}
	if runtime.GOOS == "linux" && !guard.Pin(cmd) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skip("pidfd_open unavailable in this environment")
	} else if runtime.GOOS != "linux" {
		guard.Pin(cmd)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	// Give WaitWithContext's goroutine generous headroom to mark reaped before deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	waitErr, timedOut := WaitWithContext(ctx, cmd, guard, nil)
	elapsed := time.Since(start)
	if !timedOut || !errors.Is(waitErr, fallbackErr) {
		t.Fatalf("WaitWithContext = (err=%v, timedOut=%v), want wrapped fallbackErr and timedOut=true", waitErr, timedOut)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("WaitWithContext hung for %v instead of bounding wait on fallback kill error", elapsed)
	}
}

func TestWaitWithContextJoinsGroupAndFallbackKillErrors(t *testing.T) {
	origWait := waitBeforeReapInWaitFn
	origSafe := osProcessKillSafeAfterReapFn
	origHandle := processHasKernelHandleFn
	origFallback := processKillFallbackFn
	defer func() {
		waitBeforeReapInWaitFn = origWait
		osProcessKillSafeAfterReapFn = origSafe
		processHasKernelHandleFn = origHandle
		processKillFallbackFn = origFallback
	}()

	releaseWait := make(chan struct{})
	var released bool
	releaseOnce := func() {
		if !released {
			released = true
			close(releaseWait)
		}
	}
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool {
		<-releaseWait
		return false
	}
	osProcessKillSafeAfterReapFn = func() bool { return true }
	processHasKernelHandleFn = func(_ *exec.Cmd) bool { return true }
	fallbackErr := errors.New("simulated joined fallback EPERM")
	processKillFallbackFn = func(_ *exec.Cmd) error { return fallbackErr }

	// Deliberately omit ConfigureManagedProcessGroup so Kill(-pid) fails with ESRCH (os.ErrProcessDone).
	cmd := exec.Command("sleep", "30")
	cmd.WaitDelay = 120 * time.Millisecond
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	guard := &ReapGuard{}
	if runtime.GOOS == "linux" && !guard.Pin(cmd) {
		releaseOnce()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skip("pidfd_open unavailable in this environment")
	} else if runtime.GOOS != "linux" {
		guard.Pin(cmd)
	}
	t.Cleanup(func() {
		releaseOnce()
		_ = cmd.Process.Kill()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	start := time.Now()
	waitErr, timedOut := WaitWithContext(ctx, cmd, guard, nil)
	elapsed := time.Since(start)
	if !timedOut || !errors.Is(waitErr, os.ErrProcessDone) || !errors.Is(waitErr, fallbackErr) {
		t.Fatalf("WaitWithContext = (err=%v, timedOut=%v), want joined ErrProcessDone+fallbackErr and timedOut=true", waitErr, timedOut)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("WaitWithContext hung for %v instead of bounding wait on joined kill error", elapsed)
	}
}

func TestConfigureProcessGroupRespectsSetsidAndResetsPgidAndForeground(t *testing.T) {
	sidCmd := exec.Command("true")
	sidCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	ConfigureProcessGroup(sidCmd)
	if sidCmd.SysProcAttr.Setpgid {
		t.Fatal("ConfigureProcessGroup set Setpgid=true when Setsid=true (would fail with EPERM)")
	}

	pgCmd := exec.Command("true")
	pgCmd.SysProcAttr = &syscall.SysProcAttr{Pgid: 42, Foreground: true}
	ConfigureProcessGroup(pgCmd)
	if !pgCmd.SysProcAttr.Setpgid {
		t.Fatal("expected Setpgid=true for non-Setsid command")
	}
	if pgCmd.SysProcAttr.Pgid != 0 {
		t.Fatalf("Pgid = %d, want 0", pgCmd.SysProcAttr.Pgid)
	}
	if pgCmd.SysProcAttr.Foreground {
		t.Fatal("Foreground = true, want false")
	}
}

func TestWaitWithContextBoundsWaitWhenGroupKillFailsWithoutSafeFallback(t *testing.T) {
	origPin := pinProcessGroupInWaitFn
	origWait := waitBeforeReapInWaitFn
	origSafe := osProcessKillSafeAfterReapFn
	defer func() {
		pinProcessGroupInWaitFn = origPin
		waitBeforeReapInWaitFn = origWait
		osProcessKillSafeAfterReapFn = origSafe
	}()

	pinProcessGroupInWaitFn = func(_ *exec.Cmd) *ProcessGroupPin { return nil }
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool { return false }
	osProcessKillSafeAfterReapFn = func() bool { return false }

	// Deliberately omit ConfigureManagedProcessGroup so Kill(-pid) returns ESRCH.
	cmd := exec.Command("sleep", "30")
	cmd.WaitDelay = 120 * time.Millisecond
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		//Why: WaitWithContext's background goroutine owns cmd.Wait(); only send
		// SIGKILL here so cleanup does not race with that goroutine on cmd.
		_ = cmd.Process.Kill()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	start := time.Now()
	waitErr, timedOut := WaitWithContext(ctx, cmd, nil, nil)
	elapsed := time.Since(start)
	if !timedOut || waitErr == nil || !strings.Contains(waitErr.Error(), "process group kill failed without safe leader fallback") {
		t.Fatalf("WaitWithContext = (err=%v, timedOut=%v), want bounded fallback error and timedOut=true", waitErr, timedOut)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("WaitWithContext hung for %v instead of bounding wait", elapsed)
	}
}

func TestOutputWithContextEdgePaths(t *testing.T) {
	// Already-set Stdout.
	cmdStdout := exec.Command("echo", "hi")
	cmdStdout.Stdout = &bytes.Buffer{}
	if _, err := OutputWithContext(context.Background(), cmdStdout); err == nil || !strings.Contains(err.Error(), "Stdout already set") {
		t.Fatalf("expected Stdout already set error, got %v", err)
	}

	// Pre-set Stderr is preserved rather than overwritten.
	var customStderr bytes.Buffer
	cmdStderr := exec.Command("sh", "-c", "echo err >&2; exit 3")
	cmdStderr.Stderr = &customStderr
	_, err := OutputWithContext(context.Background(), cmdStderr)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	if len(exitErr.Stderr) != 0 {
		t.Fatalf("expected ExitError.Stderr to remain empty when Stderr was pre-set, got %q", exitErr.Stderr)
	}
	if !strings.Contains(customStderr.String(), "err") {
		t.Fatalf("expected custom Stderr to capture output, got %q", customStderr.String())
	}

	// Pre-canceled context returns context.Canceled immediately.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := OutputWithContext(canceledCtx, exec.Command("sleep", "5")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Start failure propagates error.
	if _, err := OutputWithContext(context.Background(), exec.Command("/nonexistent-procutil-binary-r26")); err == nil {
		t.Fatal("expected start failure for nonexistent binary")
	}

	// Timeout with descendant returns promptly.
	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer timeoutCancel()
	start := time.Now()
	if _, err := OutputWithContext(timeoutCtx, exec.Command("sh", "-c", "sleep 30 & wait")); err == nil {
		t.Fatal("expected error on timeout with descendant")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("OutputWithContext timeout took %v, expected prompt teardown", elapsed)
	}
}

func TestPrefixSuffixSaverRingWraparound(t *testing.T) {
	// Prefix-only.
	w := &prefixSuffixSaver{N: 4}
	_, _ = w.Write([]byte("abc"))
	if got := string(w.Bytes()); got != "abc" {
		t.Fatalf("prefix-only = %q, want %q", got, "abc")
	}

	// Prefix + suffix without skip (exact boundary).
	w2 := &prefixSuffixSaver{N: 4}
	_, _ = w2.Write([]byte("abcd"))
	_, _ = w2.Write([]byte("efgh"))
	if got := string(w2.Bytes()); got != "abcdefgh" {
		t.Fatalf("exact boundary = %q, want %q", got, "abcdefgh")
	}

	// Multi-write ring-buffer wraparound.
	w3 := &prefixSuffixSaver{N: 4}
	_, _ = w3.Write([]byte("1234"))
	_, _ = w3.Write([]byte("abcd"))
	_, _ = w3.Write([]byte("ef"))
	_, _ = w3.Write([]byte("ghij"))
	got := string(w3.Bytes())
	if !strings.HasPrefix(got, "1234") || !strings.Contains(got, "omitting 6 bytes") || !strings.HasSuffix(got, "ghij") {
		t.Fatalf("wraparound Bytes() = %q, want prefix=1234, omitting 6 bytes, suffix=ghij", got)
	}
}

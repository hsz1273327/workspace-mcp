//go:build linux

package procutil

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// Package-level syscall hooks allow tests to simulate partial seccomp/kernel
// pidfd support (for example pidfd_open allowed while pidfd_send_signal or
// waitid(P_PIDFD) is blocked).
var (
	pidfdOpenFn       = unix.PidfdOpen
	pidfdSendSignalFn = unix.PidfdSendSignal
	waitidPidfdFn     = func(fd int) error {
		return unix.Waitid(unix.P_PIDFD, fd, &unix.Siginfo{}, unix.WEXITED|unix.WNOHANG, nil)
	}
	procSelfHasPidfdForPIDFn   = procSelfHasPidfdForPID
	probeProcessKernelHandleFn = probeProcessKernelHandle
	linuxClonePidfdUsableFn    = probeLinuxClonePidfdUsable
	resolveTrueBinaryFn        = resolveTrueBinary
)

type pidfdProbeState int32

const (
	pidfdStateUnknown pidfdProbeState = iota
	pidfdStateSupported
	pidfdStateUnsupported

	maxProbeEINTRRetries = 8
)

var (
	linuxPidfdProbeMu    sync.Mutex
	linuxPidfdProbeState atomic.Int32
)

func isPermanentPidfdUnsupportedErr(err error) bool {
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM)
}

func retryProbeEINTR(fn func() error) error {
	var err error
	for i := 0; i < maxProbeEINTRRetries; i++ {
		err = fn()
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
	return err
}

func resolveTrueBinary() (string, error) {
	for _, candidate := range []string{"/usr/bin/true", "/bin/true", "true"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

func probeLinuxPidfdOutcome() pidfdProbeState {
	fd, err := pidfdOpenFn(os.Getpid(), 0)
	if err != nil {
		if isPermanentPidfdUnsupportedErr(err) {
			return pidfdStateUnsupported
		}
		return pidfdStateUnknown
	}
	defer func() { _ = unix.Close(fd) }()
	if err := retryProbeEINTR(func() error { return pidfdSendSignalFn(fd, 0, nil, 0) }); err != nil {
		if isPermanentPidfdUnsupportedErr(err) {
			return pidfdStateUnsupported
		}
		return pidfdStateUnknown
	}
	if err := retryProbeEINTR(func() error { return waitidPidfdFn(fd) }); err != nil && !errors.Is(err, unix.ECHILD) {
		if isPermanentPidfdUnsupportedErr(err) {
			return pidfdStateUnsupported
		}
		return pidfdStateUnknown
	}
	return linuxClonePidfdUsableFn()
}

// probeLinuxPidfdUsable verifies that pidfd_open, pidfd_send_signal,
// waitid(P_PIDFD), and Go's clone(CLONE_PIDFD) child handle creation are all
// permitted by the running Linux kernel and seccomp/emulator environment.
// Why: Probing the three syscalls on os.Getpid() alone is insufficient — Go's
// os.checkPidfd disables pidfd mode when CLONE_PIDFD is unavailable (e.g. older
// QEMU user-mode), causing os.Process.Kill() to fall back to raw numeric PIDs.
func probeLinuxPidfdUsable() bool {
	return probeLinuxPidfdOutcome() == pidfdStateSupported
}

// probeLinuxClonePidfdUsable starts a trivial child via os/exec and verifies
// that Go's os.StartProcess (clone(CLONE_PIDFD)) actually attached a kernel
// pidfd handle in /proc/self/fd before cmd.Wait() releases it.
func probeLinuxClonePidfdUsable() pidfdProbeState {
	truePath, err := resolveTrueBinaryFn()
	if err != nil {
		return pidfdStateUnknown
	}
	cmd := exec.Command(truePath)
	if err := cmd.Start(); err != nil {
		if isPermanentPidfdUnsupportedErr(err) {
			return pidfdStateUnsupported
		}
		return pidfdStateUnknown
	}
	hasHandle, inspectErr := probeProcessKernelHandleFn(cmd)
	_ = cmd.Wait()
	if inspectErr != nil {
		return pidfdStateUnknown
	}
	if hasHandle {
		return pidfdStateSupported
	}
	return pidfdStateUnsupported
}

// linuxPidfdUsable probes Linux pidfd syscall readiness and caches only
// definitive kernel support/unsupported outcomes; transient probe failures
// fail closed for the current call without permanently disabling pidfd support.
func linuxPidfdUsable() bool {
	if state := pidfdProbeState(linuxPidfdProbeState.Load()); state != pidfdStateUnknown {
		return state == pidfdStateSupported
	}
	linuxPidfdProbeMu.Lock()
	defer linuxPidfdProbeMu.Unlock()
	if state := pidfdProbeState(linuxPidfdProbeState.Load()); state != pidfdStateUnknown {
		return state == pidfdStateSupported
	}
	switch probeLinuxPidfdOutcome() {
	case pidfdStateSupported:
		linuxPidfdProbeState.Store(int32(pidfdStateSupported))
		return true
	case pidfdStateUnsupported:
		linuxPidfdProbeState.Store(int32(pidfdStateUnsupported))
		return false
	default:
		return false
	}
}

func probeProcessKernelHandle(cmd *exec.Cmd) (bool, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 || cmd.ProcessState != nil {
		return false, nil
	}
	return procSelfHasPidfdForPIDFn(cmd.Process.Pid)
}

// processHasKernelHandle verifies that Go's os.Process actually holds an open
// Linux pidfd handle for cmd.Process.Pid (meaning Go's full checkPidfd probe —
// pidfd_open, waitid(P_PIDFD), pidfd_send_signal, and clone(CLONE_PIDFD) —
// succeeded for this started child). Callers must invoke this after cmd.Start()
// and BEFORE PinProcessGroup(cmd) or cmd.Wait() so no local ProcessGroupPin fd
// aliases Go's internal pidfd.
// Note: Go 1.25's os.Process does not export a handle-inspection method, so
// inspecting /proc/self/fdinfo is required to verify CLONE_PIDFD attachment.
func processHasKernelHandle(cmd *exec.Cmd) bool {
	hasHandle, err := probeProcessKernelHandle(cmd)
	return err == nil && hasHandle
}

func procSelfHasPidfdForPID(pid int) (bool, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return false, err
	}
	wantLine := "Pid:\t" + strconv.Itoa(pid)
	var inspectErr error
	for _, entry := range entries {
		name := entry.Name()
		target, err := os.Readlink("/proc/self/fd/" + name)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && inspectErr == nil {
				inspectErr = err
			}
			continue
		}
		if target != "anon_inode:[pidfd]" {
			continue
		}
		info, err := os.ReadFile("/proc/self/fdinfo/" + name)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && inspectErr == nil {
				inspectErr = err
			}
			continue
		}
		for _, line := range strings.Split(string(info), "\n") {
			if strings.TrimSpace(line) == wantLine {
				return true, nil
			}
		}
	}
	return false, inspectErr
}

// ProcessGroupPin holds a Linux pidfd referencing a started command leader for
// lifecycle tracking. Note that a pidfd does NOT prevent the kernel from recycling
// the numeric PID/PGID after cmd.Wait() reaps the child, so callers must never
// rely on ProcessGroupPin to justify post-reap numeric PID/PGID signaling (see
// ReapGuard.DoIfNotReaped). Close should be called after cmd.Wait() returns, or
// after all pidfd signaling attempts have completed on a bounded-fallback exit.
type ProcessGroupPin struct {
	mu     sync.RWMutex
	once   sync.Once
	closed atomic.Bool
	fd     int
	proc   *os.Process
	pid    int
}

// PinProcessGroup opens a pidfd for cmd.Process on Linux (returning nil if cmd
// is unstarted or pidfd_open is unsupported/blocked in the current kernel/sandbox).
func PinProcessGroup(cmd *exec.Cmd) *ProcessGroupPin {
	//Why: Refuse to pin after cmd.Wait() has populated cmd.ProcessState; opening
	// a pidfd on an already-reaped numeric PID could pin a recycled unrelated process.
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 || cmd.ProcessState != nil {
		return nil
	}
	fd, err := pidfdOpenFn(cmd.Process.Pid, 0)
	if err != nil {
		return nil
	}
	return &ProcessGroupPin{fd: fd, proc: cmd.Process, pid: cmd.Process.Pid}
}

// MatchesCmd reports whether p is pinned to cmd's exact started os.Process
// instance and leader PID.
// Why: Matching only numeric PID would falsely match a recycled PID after reap.
func (p *ProcessGroupPin) MatchesCmd(cmd *exec.Cmd) bool {
	return p.Pinned() && cmd != nil && cmd.Process != nil && cmd.ProcessState == nil &&
		cmd.Process.Pid > 0 && p.proc == cmd.Process && p.pid == cmd.Process.Pid
}

// Pinned reports whether this handle holds an open pidfd for the started leader
// (for lifecycle tracking only; it does not authorize post-reap numeric signaling).
func (p *ProcessGroupPin) Pinned() bool {
	return p != nil && !p.closed.Load()
}

// Signal sends sig directly to the pinned leader via pidfd_send_signal.
// Why: Unlike kill(pid, sig), pidfd_send_signal targets the kernel struct pid
// and cannot signal an unrelated recycled process after reap.
func (p *ProcessGroupPin) Signal(sig syscall.Signal) error {
	if p == nil || sig <= 0 {
		return os.ErrProcessDone
	}
	//Why: Hold RLock across closed check and pidfd_send_signal so concurrent
	// Close cannot close and allow kernel fd-number reuse mid-syscall.
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed.Load() {
		return os.ErrProcessDone
	}
	err := pidfdSendSignalFn(p.fd, sig, nil, 0)
	if errors.Is(err, unix.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// Close releases the pinned pidfd idempotently.
func (p *ProcessGroupPin) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closed.Store(true)
		_ = unix.Close(p.fd)
	})
}

//go:build linux

package procutil

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// KillTaggedProcesses terminates lingering Linux processes whose /proc/<pid>/environ
// contains the exact entry envKey=tagValue, skipping init (pid<=1) and the current
// process. Returns 0 fail-closed if envKey, tagValue, or sig is invalid.
func KillTaggedProcesses(envKey, tagValue string, sig syscall.Signal) int {
	//Why: Empty envKey/tagValue would match broad or empty prefixes and sig<=0 would
	// turn a termination sweep into POSIX existence probes; fail closed immediately.
	if envKey == "" || tagValue == "" || sig <= 0 {
		return 0
	}
	needle := []byte(envKey + "=" + tagValue)
	selfPID := os.Getpid()

	const (
		maxPasses    = 20
		pollInterval = 25 * time.Millisecond
	)
	signaled := make(map[int]struct{})
	for pass := 0; pass < maxPasses; pass++ {
		if signalTaggedPIDs(needle, selfPID, sig, signaled) == 0 {
			break
		}
		time.Sleep(pollInterval)
	}
	return len(signaled)
}

func signalTaggedPIDs(needle []byte, selfPID int, sig syscall.Signal, signaled map[int]struct{}) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	found := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		//Why: Open a pidfd BEFORE reading /proc/<pid>/environ and signal via
		// pidfd_send_signal so a process exiting mid-scan cannot cause a PID-reuse
		// kill against an unrelated replacement process.
		pidfd, fdErr := openPidfdWithTransientRetry(pid)
		if fdErr != nil {
			//Why: Fail closed when pidfd_open is unavailable or blocked (ENOSYS/EPERM)
			// rather than falling back to raw syscall.Kill(pid, sig), which is vulnerable
			// to PID recycling between reading /proc/<pid>/environ and signaling.
			continue
		}
		envBytes, readErr := os.ReadFile(filepath.Join("/proc", entry.Name(), "environ"))
		if readErr == nil && len(envBytes) > 0 && hasExactEnvironEntry(envBytes, needle) {
			//Why: Only count and retry PIDs whose signal succeeded so permanent errors
			// (e.g. EPERM on another user's process) cannot stall every cancel for 500ms.
			//Why: Route through pidfdSendSignalFn so tests can simulate EPERM/ENOSYS
			// and verify signal-dispatch behavior deterministically.
			if err := pidfdSendSignalFn(pidfd, sig, nil, 0); err == nil {
				found++
				signaled[pid] = struct{}{}
			}
		}
		_ = unix.Close(pidfd)
	}
	return found
}

func openPidfdWithTransientRetry(pid int) (int, error) {
	const maxAttempts = 3
	var fd int
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		fd, err = pidfdOpenFn(pid, 0)
		if err == nil {
			return fd, nil
		}
		if !errors.Is(err, unix.EINTR) && !errors.Is(err, unix.EMFILE) && !errors.Is(err, unix.ENFILE) {
			return -1, err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return -1, err
}

func hasExactEnvironEntry(envBytes, needle []byte) bool {
	for len(envBytes) > 0 {
		idx := bytes.IndexByte(envBytes, 0)
		var entry []byte
		if idx < 0 {
			entry = envBytes
			envBytes = nil
		} else {
			entry = envBytes[:idx]
			envBytes = envBytes[idx+1:]
		}
		if bytes.Equal(entry, needle) {
			return true
		}
	}
	return false
}

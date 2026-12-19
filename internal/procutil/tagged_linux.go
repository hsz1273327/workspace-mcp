//go:build linux

package procutil

import (
	"bytes"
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
		pidfd, fdErr := unix.PidfdOpen(pid, 0)
		if fdErr == nil {
			envBytes, readErr := os.ReadFile(filepath.Join("/proc", entry.Name(), "environ"))
			if readErr == nil && len(envBytes) > 0 && hasExactEnvironEntry(envBytes, needle) {
				found++
				if err := unix.PidfdSendSignal(pidfd, sig, nil, 0); err == nil {
					signaled[pid] = struct{}{}
				}
			}
			_ = unix.Close(pidfd)
			continue
		}
		if fdErr != unix.ENOSYS && fdErr != unix.EPERM {
			continue
		}
		envBytes, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "environ"))
		if err != nil || len(envBytes) == 0 || !hasExactEnvironEntry(envBytes, needle) {
			continue
		}
		recheck, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "environ"))
		if err != nil || !hasExactEnvironEntry(recheck, needle) {
			continue
		}
		found++
		if err := syscall.Kill(pid, sig); err == nil {
			signaled[pid] = struct{}{}
		}
	}
	return found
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

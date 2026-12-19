//go:build linux

package procutil

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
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
		pids := findTaggedPIDs(needle, selfPID)
		if len(pids) == 0 {
			break
		}
		for _, pid := range pids {
			if err := syscall.Kill(pid, sig); err == nil {
				signaled[pid] = struct{}{}
			}
		}
		time.Sleep(pollInterval)
	}
	return len(signaled)
}

func findTaggedPIDs(needle []byte, selfPID int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var matched []int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		envBytes, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "environ"))
		if err != nil || len(envBytes) == 0 {
			continue
		}
		if hasExactEnvironEntry(envBytes, needle) {
			matched = append(matched, pid)
		}
	}
	return matched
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

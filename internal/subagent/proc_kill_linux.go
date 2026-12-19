//go:build linux

package subagent

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const subagentRunIDEnv = "WORKSPACE_MCP_SUBAGENT_RUN_ID"

// killDirectTaggedProcesses terminates any lingering descendant processes on Linux that
// inherited WORKSPACE_MCP_SUBAGENT_RUN_ID=<runID>, including detached children that called
// setsid() and escaped the leader's process group before MarkReaped().
func killDirectTaggedProcesses(runID string) {
	if runID == "" {
		return
	}
	needle := []byte(subagentRunIDEnv + "=" + runID)
	selfPID := os.Getpid()

	const (
		maxPasses    = 20
		pollInterval = 25 * time.Millisecond
	)
	for pass := 0; pass < maxPasses; pass++ {
		pids := findTaggedPIDs(needle, selfPID)
		if len(pids) == 0 {
			return
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(pollInterval)
	}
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

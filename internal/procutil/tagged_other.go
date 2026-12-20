//go:build !linux

package procutil

import "syscall"

// KillTaggedProcesses is a safe no-op on non-Linux platforms that do not expose
// /proc/<pid>/environ for descendant tag scanning.
func KillTaggedProcesses(envKey, tagValue string, sig syscall.Signal) int {
	return 0
}

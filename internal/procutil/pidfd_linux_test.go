//go:build linux

package procutil

import (
	"context"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPidfdUnavailableFailClosedLinux(t *testing.T) {
	orig := pidfdOpenFn
	pidfdOpenFn = func(_ int, _ int) (int, error) {
		return -1, unix.EPERM
	}
	defer func() { pidfdOpenFn = orig }()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sleep", "10")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if pin := PinProcessGroup(cmd); pin != nil || pin.Pinned() {
		t.Fatalf("expected nil/unpinned ProcessGroupPin when pidfd_open returns EPERM")
	}
	waitErr, timedOut := WaitWithContext(ctx, cmd, nil, nil)
	if waitErr == nil || !timedOut {
		t.Fatalf("WaitWithContext(unpinned timeout) = (%v, %v), want (non-nil, true)", waitErr, timedOut)
	}
	if killed := KillTaggedProcesses("WORKSPACE_MCP_TEST_TAG", "never-used", syscall.SIGKILL); killed != 0 {
		t.Fatalf("KillTaggedProcesses with EPERM pidfd_open = %d, want 0", killed)
	}
}

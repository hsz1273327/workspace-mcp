//go:build linux

package procutil

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProcessGroupPinSignalMapsESRCHToErrProcessDone(t *testing.T) {
	origSend := pidfdSendSignalFn
	defer func() { pidfdSendSignalFn = origSend }()
	pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error {
		return unix.ESRCH
	}
	pin := &ProcessGroupPin{fd: 999}
	err := pin.Signal(syscall.SIGKILL)
	if !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("Signal(ESRCH) = %v, want os.ErrProcessDone", err)
	}
}

func TestOpenPidfdWithTransientRetryRecoversAfterEMFILE(t *testing.T) {
	origOpen := pidfdOpenFn
	defer func() { pidfdOpenFn = origOpen }()
	calls := 0
	pidfdOpenFn = func(int, int) (int, error) {
		calls++
		if calls == 1 {
			return -1, unix.EMFILE
		}
		return 42, nil
	}
	fd, err := openPidfdWithTransientRetry(os.Getpid())
	if err != nil || fd != 42 || calls != 2 {
		t.Fatalf("openPidfdWithTransientRetry = (%d, %v) after %d calls, want (42, nil) after 2 calls", fd, err, calls)
	}
}

func TestOutputWithContextPreCanceledDoesNotMutateStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	cmd := exec.Command("true")
	out, err := OutputWithContext(ctx, cmd)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("OutputWithContext(canceled) err = %v, want context.Canceled", err)
	}
	if len(out) != 0 {
		t.Fatalf("expected empty output, got %q", string(out))
	}
	if cmd.Stdout != nil || cmd.Stderr != nil {
		t.Fatalf("expected cmd.Stdout and cmd.Stderr to remain nil on pre-canceled ctx")
	}
}

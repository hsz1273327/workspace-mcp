//go:build unix

package security

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestR8OpenTaskLogReadOnlyRejectsFIFO(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "bg-fifo.log")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		f, err := OpenTaskLogReadOnly(fifoPath)
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected OpenTaskLogReadOnly to reject FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("OpenTaskLogReadOnly blocked on FIFO instead of failing closed with O_NONBLOCK")
	}
}

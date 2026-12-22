//go:build unix

package task

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestR8LogReadersDoNotBlockOnFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "rev-fifo.log")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if hdr := readLogHeader(fifo, 128); len(hdr) != 0 {
			t.Errorf("expected empty header on FIFO, got %q", string(hdr))
		}
		bt := &bgTask{buf: newLockedBuffer(4096, nil)}
		if summary := extractLiveSubagentSummary(bt, fifo, true); summary != "" {
			t.Errorf("expected empty summary on FIFO, got %q", summary)
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("log readers blocked on FIFO instead of failing closed with O_NONBLOCK")
	}
}

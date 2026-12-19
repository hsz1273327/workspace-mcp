//go:build unix

package task

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestGitCommitPolicyRejectsFIFOAndSymlink(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "msg.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	root, err := security.OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if got := readCommitMsgFile(root, dir, dir, "msg.fifo"); got != "" {
			t.Errorf("readCommitMsgFile(fifo) = %q, want empty", got)
		}
		src := &rootDocSource{root: root}
		if src.Exists("msg.fifo") {
			t.Errorf("rootDocSource.Exists(fifo) = true, want false")
		}
		if _, ok, err := src.ReadPrefix("msg.fifo", 128); err == nil || ok {
			t.Errorf("rootDocSource.ReadPrefix(fifo) = (ok=%v, err=%v), want error", ok, err)
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("git commit policy read blocked on FIFO")
	}
}

//go:build unix

package task

import (
	"os"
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
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# EN\n"), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "README.zh-CN.md"), 0o600); err != nil {
		t.Fatalf("mkfifo sibling: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "docs"), 0o600); err != nil {
		t.Fatalf("mkfifo docs parent: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "exceeds max entries.fifo"), 0o600); err != nil {
		t.Fatalf("mkfifo sentinel-substring: %v", err)
	}
	root, err := security.OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if got, err := readCommitMsgFile(root, dir, dir, "msg.fifo"); err == nil || got != "" {
			t.Errorf("readCommitMsgFile(fifo) = (%q, %v), want empty string and non-nil error", got, err)
		}
		src := &rootDocSource{root: root}
		if exists, err := src.Exists("msg.fifo"); err == nil || exists {
			t.Errorf("rootDocSource.Exists(fifo) = (%v, %v), want (false, non-nil error)", exists, err)
		}
		if exists, err := src.Exists("exceeds max entries.fifo"); err == nil || exists {
			t.Errorf("rootDocSource.Exists(sentinel-substring fifo) = (%v, %v), want (false, non-nil error)", exists, err)
		}
		if exists, err := src.Exists("missing.md"); err != nil || exists {
			t.Errorf("rootDocSource.Exists(missing) = (%v, %v), want (false, nil)", exists, err)
		}
		if _, ok, err := src.ReadPrefix("msg.fifo", 128); err == nil || ok {
			t.Errorf("rootDocSource.ReadPrefix(fifo) = (ok=%v, err=%v), want error", ok, err)
		}
		requireParity := true
		policy := GitCommitPolicy{RequireBilingualParity: &requireParity}
		if err := checkBilingualDocsOnFiles(dir, []string{"README.md"}, policy, "test/proj"); err == nil {
			t.Errorf("checkBilingualDocsOnFiles expected fail-closed error on FIFO sibling, got nil")
		}
		if err := checkBilingualDocsOnFiles(dir, []string{"docs/guide.md"}, policy, "test/proj"); err == nil {
			t.Errorf("checkBilingualDocsOnFiles expected fail-closed error on FIFO docs parent, got nil")
		}
		checkLinks := false
		policyNoLinks := GitCommitPolicy{RequireBilingualParity: &requireParity, CheckBilingualLinks: &checkLinks}
		if err := checkBilingualDocsOnFiles(dir, []string{"docs/guide.md"}, policyNoLinks, "test/proj"); err == nil {
			t.Errorf("checkBilingualDocsOnFiles(check_bilingual_links=false) expected fail-closed error on FIFO docs parent, got nil")
		}
		if _, err := src.FindSiblingsCaseInsensitive("docs/guide.zh-CN.md"); err == nil {
			t.Errorf("rootDocSource.FindSiblingsCaseInsensitive expected fail-closed error on FIFO docs parent, got nil")
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("git commit policy read blocked on FIFO")
	}
}

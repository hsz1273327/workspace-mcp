package workspace

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadFileRejectsFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("FIFO test requires POSIX mkfifo")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(repo, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	_, err = svc.ReadFile("github.com/org/repo/pipe.fifo", 1, 20)
	if err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected ReadFile on FIFO to fail with regular file error, got: %v", err)
	}
}

func TestAssetsRejectHiddenSegmentsInListAndImport(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	if err := os.MkdirAll(filepath.Join(inbox, ".hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inbox, ".hidden", "secret.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	if _, err := svc.ListInbox(inbox, ".hidden", 3, 50); err == nil || !strings.Contains(err.Error(), "hidden") {
		t.Fatalf("expected ListInbox on hidden sub_dir to fail, got: %v", err)
	}
	if _, err := svc.ImportAsset(inbox, ".hidden/secret.txt", "github.com/org/repo/secret.txt", 1024*1024, true); err == nil || !strings.Contains(err.Error(), "hidden") {
		t.Fatalf("expected ImportAsset from hidden path to fail, got: %v", err)
	}
}

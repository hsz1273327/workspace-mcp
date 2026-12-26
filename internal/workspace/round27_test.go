package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound27ReadFileContextHonorsCancellation(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "sample.txt"), []byte("line1\nline2\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"*"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = svc.ReadFileContext(ctx, "github.com/org/repo/sample.txt", 1, 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

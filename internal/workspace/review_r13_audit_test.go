package workspace

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadFileContext_StartLineBeyondEOFClampsEndLineToZero(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "o", "r")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "sample.txt"), []byte("a\nb\nc\nd\ne\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/o/r"}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	res, err := svc.ReadFileContext(context.Background(), "github.com/o/r/sample.txt", 100, 20)
	if err != nil {
		t.Fatalf("ReadFileContext failed: %v", err)
	}
	if res.Content != "" || res.StartLine != 100 || res.EndLine != 0 || res.TotalLines != 5 || res.Truncated {
		t.Fatalf("unexpected result for start_line beyond EOF: %+v", res)
	}
}

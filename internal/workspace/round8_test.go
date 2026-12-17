package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestSearchCode_FilenameWithColon(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "demo")
	colonDir := filepath.Join(repo, "dir:v1")
	if err := os.MkdirAll(colonDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(colonDir, "a:b.txt")
	if err := os.WriteFile(target, []byte("hello needle:value world\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	guard, err := security.NewPathGuard(root, []string{"github.com/org/demo"})
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	matches, err := svc.SearchCode("github.com/org/demo", "needle:value", 10)
	if err != nil {
		t.Fatalf("SearchCode: %v", err)
	}
	if len(matches) != 1 || matches[0].File != "github.com/org/demo/dir:v1/a:b.txt" || matches[0].Line != 1 {
		t.Fatalf("unexpected matches for colon path: %+v", matches)
	}
}

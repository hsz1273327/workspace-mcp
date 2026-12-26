package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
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

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/demo"}))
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

func TestSearchCodeBuiltin_HonorsContextCancellation(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("needle\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/demo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = svc.searchCodeBuiltin(ctx, repo, regexp.MustCompile("needle"), 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from searchCodeBuiltin, got %v", err)
	}
}

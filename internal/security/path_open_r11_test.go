package security

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestPathGuardOpen_ConfinedToRepoRoot(t *testing.T) {
	wsRoot := t.TempDir()
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	repoA := filepath.Join(wsRoot, "github.com", "org", "repo-a")
	repoB := filepath.Join(wsRoot, "github.com", "org", "repo-b")
	if err := os.MkdirAll(filepath.Join(repoA, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir repoA: %v", err)
	}
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatalf("mkdir repoB: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoA, "sub", "ok.txt"), []byte("hello-a"), 0o600); err != nil {
		t.Fatalf("write ok.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoB, "private.txt"), []byte("secret-b"), 0o600); err != nil {
		t.Fatalf("write private.txt: %v", err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(repoA, "escape-outside.txt")); err != nil {
		t.Fatalf("symlink outside: %v", err)
	}
	if err := os.Symlink(filepath.Join(repoB, "private.txt"), filepath.Join(repoA, "escape-sibling.txt")); err != nil {
		t.Fatalf("symlink sibling: %v", err)
	}

	guard, err := NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/org/repo-a"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	f, _, err := guard.Open("github.com/org/repo-a/sub/ok.txt")
	if err != nil {
		t.Fatalf("Open valid file failed: %v", err)
	}
	data, readErr := io.ReadAll(f)
	_ = f.Close()
	if readErr != nil || string(data) != "hello-a" {
		t.Fatalf("unexpected content %q err=%v", string(data), readErr)
	}

	if f2, _, err := guard.Open("github.com/org/repo-a/escape-outside.txt"); err == nil {
		_ = f2.Close()
		t.Fatal("expected symlink escaping workspace root to be rejected")
	}
	if f3, _, err := guard.Open("github.com/org/repo-a/escape-sibling.txt"); err == nil {
		_ = f3.Close()
		t.Fatal("expected symlink escaping into disallowed sibling repo to be rejected")
	}
}

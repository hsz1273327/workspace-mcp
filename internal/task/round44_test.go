//go:build unix

package task

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLoadRepoIssueTemplateSecurity(t *testing.T) {
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitCfg := filepath.Join(gitDir, "config")
	if err := os.WriteFile(gitCfg, []byte("[core]\n\tsecret = topsecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid regular template file works.
	tplDir := filepath.Join(repo, ".workspace-mcp", "templates")
	if err := os.MkdirAll(tplDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tplPath := filepath.Join(tplDir, "issue.md")
	if err := os.WriteFile(tplPath, []byte("TEMPLATE {{BACKGROUND}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ""); got != "TEMPLATE {{BACKGROUND}}" {
		t.Fatalf("expected valid template content, got %q", got)
	}

	// 2. Direct .git templateDir rejected.
	if err := os.WriteFile(filepath.Join(gitDir, "issue.md"), []byte("LEAK"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ".git"); got != "" {
		t.Fatalf("expected .git templateDir rejected, got %q", got)
	}

	// 3. Symlink leaf pointing to .git/config rejected.
	if err := os.Remove(tplPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../.git/config", tplPath); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ""); got != "" {
		t.Fatalf("expected symlink issue.md -> .git/config rejected, got %q", got)
	}

	// 4. Symlink parent directory rejected.
	linkDir := filepath.Join(repo, "linktpl")
	if err := os.Symlink(".git", linkDir); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, "linktpl"); got != "" {
		t.Fatalf("expected symlink parent dir rejected, got %q", got)
	}

	// 5. Hardlink to .git/config rejected.
	if err := os.Remove(tplPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(gitCfg, tplPath); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ""); got != "" {
		t.Fatalf("expected hardlink to .git/config rejected, got %q", got)
	}

	// 6. FIFO at issue.md rejected without blocking.
	if err := os.Remove(tplPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tplPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan string, 1)
	go func() {
		done <- loadRepoIssueTemplate(repo, "")
	}()
	select {
	case got := <-done:
		if got != "" {
			t.Fatalf("expected FIFO issue.md rejected, got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("loadRepoIssueTemplate blocked on FIFO")
	}
}

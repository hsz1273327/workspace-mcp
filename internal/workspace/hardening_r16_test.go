package workspace

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestSearchCodeBuiltin_UsesOSRootToRejectSymlinkEscape_R16(t *testing.T) {
	wsRoot := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE_SECRET_TOKEN_R16\n"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "ok.go"), []byte("package demo\n// SAFE_TOKEN_R16\n"), 0o644); err != nil {
		t.Fatalf("write ok.go: %v", err)
	}
	linkPath := filepath.Join(repoDir, "escape_link.txt")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	// Direct searchSingleFile with SafeRoot must refuse to open symlink escaping root.
	rootFD, err := security.OpenSafeRoot(guard.Root())
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = rootFD.Close() }()

	if _, err := searchSingleFile(context.Background(), rootFD, guard.Root(), linkPath, regexp.MustCompile("OUTSIDE_SECRET_TOKEN_R16"), 10); err == nil {
		t.Fatal("expected searchSingleFile with os.Root to reject symlink pointing outside workspace root")
	}

	// Builtin search must find safe file and never leak outside symlink target.
	secretMatches, err := svc.searchCodeBuiltin(context.Background(), repoDir, regexp.MustCompile("OUTSIDE_SECRET_TOKEN_R16"), 10)
	if err != nil {
		t.Fatalf("searchCodeBuiltin(secret): %v", err)
	}
	if len(secretMatches) != 0 {
		t.Fatalf("expected 0 matches for outside symlink target, got %+v", secretMatches)
	}

	safeMatches, err := svc.searchCodeBuiltin(context.Background(), repoDir, regexp.MustCompile("SAFE_TOKEN_R16"), 10)
	if err != nil {
		t.Fatalf("searchCodeBuiltin(safe): %v", err)
	}
	if len(safeMatches) != 1 {
		t.Fatalf("expected 1 match for safe file, got %d", len(safeMatches))
	}
}

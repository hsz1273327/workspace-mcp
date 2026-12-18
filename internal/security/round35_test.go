package security

import (
	"path/filepath"
	"testing"
)

func TestRound35_ReservedReviewWorktreeCaseInsensitive(t *testing.T) {
	root := t.TempDir()
	guard, err := NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	upper := filepath.Join(root, ".WORKSPACE-MCP-REVIEW", "rev-1", "repo")
	if !guard.IsReservedPath(upper) {
		t.Fatalf("expected IsReservedPath to match uppercase %q", upper)
	}
	if pid := guard.ProjectID(upper); pid != "" {
		t.Fatalf("expected ProjectID to return empty for uppercase reserved dir, got %q", pid)
	}
}

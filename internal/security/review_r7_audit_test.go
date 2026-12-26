package security

import (
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestNormalizePathSegmentAndReservedReviewVariantsR7(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{".git", ".git"},
		{".git.", ".git"},
		{".git ", ".git"},
		{".GIT. .", ".GIT"},
		{".workspace-mcp-review.", ".workspace-mcp-review"},
		{".WORKSPACE-MCP-REVIEW ", ".WORKSPACE-MCP-REVIEW"},
		{"normal", "normal"},
	}
	for _, tc := range cases {
		if got := NormalizePathSegment(tc.in); got != tc.want {
			t.Fatalf("NormalizePathSegment(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	root := t.TempDir()
	guard, err := NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	for _, variant := range []string{
		".workspace-mcp-review",
		".WORKSPACE-MCP-REVIEW",
		".workspace-mcp-review.",
		".workspace-mcp-review ",
		".WORKSPACE-MCP-REVIEW. ",
	} {
		candidate := filepath.Join(guard.Root(), variant, "org", "repo")
		if !guard.IsReservedPath(candidate) {
			t.Fatalf("IsReservedPath(%q) = false, want true", candidate)
		}
		if got := guard.ProjectID(candidate); got != "" {
			t.Fatalf("ProjectID(%q) = %q, want empty", candidate, got)
		}
	}

	validRepo := filepath.Join(guard.Root(), "github.com", "org", "repo")
	if got := guard.ProjectID(validRepo); got != "github.com/org/repo" {
		t.Fatalf("ProjectID(%q) = %q, want github.com/org/repo", validRepo, got)
	}
}

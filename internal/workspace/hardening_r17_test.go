package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestListWorkspaces_FallsBackToCanonicalIDOnAliasCollision_R17(t *testing.T) {
	seen := make(map[string]string)
	var alias, canonicalA, canonicalB string
	for i := 0; i < 200000; i++ {
		canonical := fmt.Sprintf("github.com/owner-%d/demo", i)
		candidate := security.WorkspaceAlias(canonical)
		if existing, ok := seen[candidate]; ok && existing != canonical {
			alias, canonicalA, canonicalB = candidate, existing, canonical
			break
		}
		seen[candidate] = canonical
	}
	if alias == "" {
		t.Fatal("failed to synthesize alias collision")
	}

	wsRoot := t.TempDir()
	for _, canonical := range []string{canonicalA, canonicalB} {
		if err := os.MkdirAll(filepath.Join(wsRoot, filepath.FromSlash(canonical)), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	list, err := svc.ListWorkspaces()
	if err != nil {
		t.Fatalf("ListWorkspaces: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 workspaces, got %d", len(list))
	}
	for _, info := range list {
		if info.Alias == alias {
			t.Fatalf("expected colliding repo %q to fall back to canonical ID instead of ambiguous alias %q", info.Name, alias)
		}
		if info.Alias != info.Name {
			t.Fatalf("expected colliding repo %q Alias to equal canonical Name, got %q", info.Name, info.Alias)
		}
	}
}

package subagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestResolveRolePolicySyntheticGitAllowsWildcardAndMissingRootRWDirs(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.SubagentConfig{
		Roles: map[string]config.SubagentRoleConfig{
			"tester": {
				WritablePaths: []string{"**/*_test.go"},
			},
			"docs_writer": {
				WritablePaths: []string{"docs/**"},
			},
			"restricted": {
				WritablePaths: []string{"**/*_test.go", "docs/**"},
				DeniedPaths:   []string{"docs/secret/**"},
			},
		},
	}

	// 1. Leading wildcard with only synthetic .git denies -> grants repoRoot RW + Docker .git:ro overlay.
	testerPol, err := ResolveRolePolicy(cfg, "tester", nil)
	if err != nil {
		t.Fatalf("ResolveRolePolicy(tester): %v", err)
	}
	rwDirs := DeriveLandlockRWDirsWithDenied(repo, testerPol.WritablePaths, testerPol.DeniedPaths)
	if len(rwDirs) != 1 || filepath.Clean(rwDirs[0]) != filepath.Clean(repo) {
		t.Fatalf("DeriveLandlockRWDirsWithDenied(tester) = %v, want [%s]", rwDirs, repo)
	}
	dockerArgs := strings.Join(buildScopedDockerRepoMountsWithDenied(repo, testerPol.WritablePaths, testerPol.DeniedPaths), " ")
	if !strings.Contains(dockerArgs, filepath.Join(repo, ".git")+":"+filepath.Join(repo, ".git")+":ro") {
		t.Fatalf("expected Docker .git:ro overlay when repoRoot is RW, got %q", dockerArgs)
	}

	// 2. Missing top-level writable dir with only synthetic .git denies -> falls back to repoRoot RW.
	docsPol, err := ResolveRolePolicy(cfg, "docs_writer", nil)
	if err != nil {
		t.Fatalf("ResolveRolePolicy(docs_writer): %v", err)
	}
	rwDirs = DeriveLandlockRWDirsWithDenied(repo, docsPol.WritablePaths, docsPol.DeniedPaths)
	if len(rwDirs) != 1 || filepath.Clean(rwDirs[0]) != filepath.Clean(repo) {
		t.Fatalf("DeriveLandlockRWDirsWithDenied(docs_writer) = %v, want [%s]", rwDirs, repo)
	}

	// 3. Explicit role denied_paths still fails closed (no repoRoot RW).
	restrictedPol, err := ResolveRolePolicy(cfg, "restricted", nil)
	if err != nil {
		t.Fatalf("ResolveRolePolicy(restricted): %v", err)
	}
	rwDirs = DeriveLandlockRWDirsWithDenied(repo, restrictedPol.WritablePaths, restrictedPol.DeniedPaths)
	if len(rwDirs) != 0 {
		t.Fatalf("DeriveLandlockRWDirsWithDenied(restricted) = %v, want empty (fail-closed)", rwDirs)
	}
}

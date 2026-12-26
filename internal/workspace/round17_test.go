package workspace

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestNormalizeSyncJobIDRejectsUint64Overflow(t *testing.T) {
	overflow := uint64(math.MaxInt64) + 1
	if _, _, err := normalizeSyncJobID(overflow); err == nil {
		t.Fatalf("expected normalizeSyncJobID(%d) to reject uint64 overflow", overflow)
	}
	if _, _, err := normalizeSyncJobID(uint64(math.MaxUint64)); err == nil {
		t.Fatal("expected normalizeSyncJobID(MaxUint64) to reject uint64 overflow")
	}

	got, ok, err := normalizeSyncJobID(uint64(42))
	if err != nil || !ok || got != int64(42) {
		t.Fatalf("expected valid uint64(42) -> int64(42), got (%v, %v, %v)", got, ok, err)
	}
}

func TestReadFileAndReadFileBytesRejectGitMetadata(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "alpha")
	gitCfg := filepath.Join(repo, ".git", "config")
	if err := os.MkdirAll(filepath.Dir(gitCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gitCfg, []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/alpha"}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	alias := security.WorkspaceAlias("github.com/org/alpha")

	if _, err := svc.ReadFile(alias+"/.git/config", 1, 50); err == nil || !strings.Contains(err.Error(), ".git") {
		t.Fatalf("expected ReadFile(.git/config) to fail, got: %v", err)
	}
	if _, _, err := svc.ReadFileBytes(alias+"/.git/config", 1024); err == nil || !strings.Contains(err.Error(), ".git") {
		t.Fatalf("expected ReadFileBytes(.git/config) to fail, got: %v", err)
	}
}

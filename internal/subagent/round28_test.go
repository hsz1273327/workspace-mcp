package subagent

import (
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound28HasGitMetadataSegmentCaseInsensitive(t *testing.T) {
	for _, p := range []string{".git", ".GIT", ".GIT/config", "sub/.Git/hooks/pre-commit", "./.gIt/HEAD"} {
		if !hasGitMetadataSegment(p) {
			t.Errorf("hasGitMetadataSegment(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"src/main.go", ".github/workflows/ci.yml", ".gitignore"} {
		if hasGitMetadataSegment(p) {
			t.Errorf("hasGitMetadataSegment(%q) = true, want false", p)
		}
	}
}

func TestRound28MergeEnvPairsReplacesExistingHome(t *testing.T) {
	base := []string{"PATH=/usr/bin", "HOME=/host/home", "LANG=C.UTF-8"}
	got := security.MergeEnvPairs(base, []string{"HOME=/tmp/isolated", "EXTRA=1"})
	homeCount := 0
	var homeVal string
	for _, kv := range got {
		if strings.HasPrefix(kv, "HOME=") {
			homeCount++
			homeVal = kv
		}
	}
	if homeCount != 1 || homeVal != "HOME=/tmp/isolated" {
		t.Fatalf("expected single HOME=/tmp/isolated, got count=%d val=%q full=%v", homeCount, homeVal, got)
	}
	if got[len(got)-1] != "EXTRA=1" {
		t.Fatalf("expected EXTRA=1 appended, got %v", got)
	}
}

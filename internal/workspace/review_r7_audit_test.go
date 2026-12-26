package workspace

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestTrailingDotSpaceSkippedAndGitMetadataSegmentsR7(t *testing.T) {
	for _, name := range []string{
		".git.",
		".git ",
		".GIT. ",
		"node_modules.",
		"NODE_MODULES ",
		"vendor.",
		".venv ",
	} {
		if !isSkippedRepoDirName(name) {
			t.Fatalf("isSkippedRepoDirName(%q) = false, want true", name)
		}
	}

	for _, rel := range []string{".git./config", "sub/.GIT /HEAD", `a\.git.\index`} {
		if !containsGitMetadataSegment(rel) {
			t.Fatalf("containsGitMetadataSegment(%q) = false, want true", rel)
		}
	}
	if containsGitMetadataSegment("src/github/config") {
		t.Fatalf("containsGitMetadataSegment(src/github/config) = true, want false")
	}

	if runtime.GOOS == "windows" {
		// Windows strips trailing dots/spaces on MkdirAll, so filesystem-level
		// creation of literal ".git." directories is only meaningful on POSIX.
		return
	}

	wsRoot := t.TempDir()
	proj := "github.com/org/r7skip"
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	for _, dir := range []string{".git.", ".GIT ", "node_modules.", "src"} {
		if err := os.MkdirAll(filepath.Join(repoDir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, dir, "sample.txt"), []byte("NEEDLE_R7\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	listed, err := svc.ListDir(proj, 3, true, 100)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	for _, entry := range listed.Entries {
		if entry.Path != "src" && entry.Path != "src/sample.txt" {
			t.Fatalf("ListDir leaked skipped variant entry %q (entries=%+v)", entry.Path, listed.Entries)
		}
	}

	matches, err := svc.SearchCodeContext(context.Background(), proj, "NEEDLE_R7", 20)
	if err != nil {
		t.Fatalf("SearchCodeContext: %v", err)
	}
	if len(matches) != 1 || filepath.Base(filepath.Dir(matches[0].File)) != "src" {
		t.Fatalf("SearchCodeContext matches = %+v, want only src/sample.txt", matches)
	}
}

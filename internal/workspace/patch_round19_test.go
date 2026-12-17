package workspace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCommitStagedPatchesRollsBackPartiallyCreatedDirsOnMkdirError(t *testing.T) {
	repoRoot := t.TempDir()
	// Create a regular file at a/b so mkdirAllInRoot("a/b/c") fails after verifying "a".
	if err := os.MkdirAll(filepath.Join(repoRoot, "existing"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "existing", "blocker"), []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	staged := []stagedFilePatch{
		{
			relPath:  "newparent/sub/ok.txt",
			op:       patchOpCreate,
			newBytes: []byte("hello\n"),
			origMode: 0o644,
		},
		{
			relPath:  "existing/blocker/nested/fail.txt",
			op:       patchOpCreate,
			newBytes: []byte("fail\n"),
			origMode: 0o644,
		},
	}
	if err := commitStagedPatches(root, staged); err == nil {
		t.Fatal("expected commitStagedPatches to fail when parent path collides with regular file")
	}
	if _, statErr := os.Lstat(filepath.Join(repoRoot, "newparent")); !os.IsNotExist(statErr) {
		t.Fatalf("expected newly created parent directory newparent to be rolled back, stat err=%v", statErr)
	}
}

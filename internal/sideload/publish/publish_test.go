package publish

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func TestStageAndPublishAtomicAndConflictRollback(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	src1 := filepath.Join(srcDir, "a.png")
	src2 := filepath.Join(srcDir, "b.png")
	if err := os.WriteFile(src1, []byte("img-a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src2, []byte("img-b"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, rollback, err := StageAndPublish(dstDir, []ArtifactSpec{
		{SourcePath: src1, RelPath: "renders/a.png", MIME: "image/png"},
		{SourcePath: src2, RelPath: "renders/b.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 2048})
	if err != nil {
		t.Fatalf("StageAndPublish error = %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 published artifacts, got %d", len(out))
	}

	// Second publish with collision must fail with publish_conflict and not leave extra files.
	src3 := filepath.Join(srcDir, "c.png")
	if err := os.WriteFile(src3, []byte("img-c"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err = StageAndPublish(dstDir, []ArtifactSpec{
		{SourcePath: src3, RelPath: "renders/c.png", MIME: "image/png"},
		{SourcePath: src1, RelPath: "renders/a.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 2048})
	if code, _ := errcode.CodeOf(err); code != errcode.PublishConflict {
		t.Fatalf("expected publish_conflict, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dstDir, "renders/c.png")); !os.IsNotExist(statErr) {
		t.Fatalf("expected c.png not published on batch conflict")
	}

	// Explicit rollback removes published batch cleanly.
	if err := rollback(); err != nil {
		t.Fatalf("rollback error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dstDir, "renders/a.png")); !os.IsNotExist(statErr) {
		t.Fatalf("expected a.png removed after rollback")
	}
}

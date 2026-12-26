package publish

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestPublishRejectsSymlinkSourceAndSetsReadableMode(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	realFile := filepath.Join(srcDir, "real.png")
	if err := os.WriteFile(realFile, []byte("png-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(srcDir, "link.png")
	if err := os.Symlink(realFile, symFile); err == nil {
		_, _, err := StageAndPublish(dstDir, []ArtifactSpec{
			{SourcePath: symFile, RelPath: "out/link.png", MIME: "image/png"},
		}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 2048})
		if code, _ := errcode.CodeOf(err); code != errcode.InvalidArtifact {
			t.Fatalf("expected invalid_artifact for symlink source, got %v", err)
		}
	}

	_, _, err := StageAndPublish(dstDir, []ArtifactSpec{
		{SourcePath: realFile, RelPath: "out/real.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 2048})
	if err != nil {
		t.Fatalf("StageAndPublish error = %v", err)
	}
	fi, err := os.Stat(filepath.Join(dstDir, "out/real.png"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o644 {
		t.Fatalf("published file mode = %o, want 0644", got)
	}
}

func TestPublishEnforcesTotalBudgetBeforeCopy(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	big := filepath.Join(srcDir, "big.bin")
	if err := os.WriteFile(big, make([]byte, 200), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := StageAndPublish(dstDir, []ArtifactSpec{
		{SourcePath: big, RelPath: "out/big.bin", MIME: "application/octet-stream"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 100})
	if code, _ := errcode.CodeOf(err); code != errcode.InvalidArtifact {
		t.Fatalf("expected invalid_artifact when single artifact exceeds MaxTotalBytes, got %v", err)
	}
}

func TestFailedPublishLeavesDestRootUnchanged(t *testing.T) {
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
	// Pre-create a conflicting file for the second item while the first item creates nested dirs.
	if err := os.WriteFile(filepath.Join(dstDir, "existing.png"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, err := StageAndPublish(dstDir, []ArtifactSpec{
		{SourcePath: src1, RelPath: "newdir/sub/a.png", MIME: "image/png"},
		{SourcePath: src2, RelPath: "existing.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 4096})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.PublishConflict {
		t.Fatalf("expected publish_conflict, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dstDir, "newdir")); !os.IsNotExist(statErr) {
		t.Fatalf("expected newly created directory newdir to be cleaned up on failed publish, stat err = %v", statErr)
	}
}

func TestPublishMaxInt64AndParentCollisionClassification(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	src := filepath.Join(srcDir, "ok.png")
	if err := os.WriteFile(src, []byte("payload-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	// math.MaxInt64 must not overflow to a negative LimitReader cap.
	out, _, err := StageAndPublish(dstDir, []ArtifactSpec{
		{SourcePath: src, RelPath: "ok.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: math.MaxInt64, MaxTotalBytes: math.MaxInt64})
	if err != nil {
		t.Fatalf("StageAndPublish(math.MaxInt64) error = %v", err)
	}
	if len(out) != 1 || out[0].SizeBytes != int64(len("payload-bytes")) {
		t.Fatalf("unexpected published artifact with math.MaxInt64: %+v", out)
	}

	// Destination parent path colliding with an existing regular file must map to PublishConflict.
	if err := os.WriteFile(filepath.Join(dstDir, "blocker"), []byte("not-a-dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err = StageAndPublish(dstDir, []ArtifactSpec{
		{SourcePath: src, RelPath: "blocker/child.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 4096})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.PublishConflict {
		t.Fatalf("expected publish_conflict for non-dir destination parent collision, got %v", err)
	}
}

func TestTwoPhaseStageAndPublishStagedWithSymlinkSwapProtection(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	decoyDir := filepath.Join(tmp, "decoy")
	for _, d := range []string{srcDir, dstDir, decoyDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(srcDir, "img.png")
	if err := os.WriteFile(src, []byte("png-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dstDir, []ArtifactSpec{
		{SourceRoot: srcDir, SourcePath: src, RelPath: "nested/img.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 4096})
	if err != nil {
		t.Fatalf("Stage error = %v", err)
	}
	// Destination file must not exist yet before PublishStaged.
	if _, statErr := os.Stat(filepath.Join(dstDir, "nested", "img.png")); !os.IsNotExist(statErr) {
		_ = batch.Cleanup()
		t.Fatalf("expected destination file not to exist before PublishStaged")
	}
	out, rollback, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged error = %v", err)
	}
	if len(out) != 1 || out[0].Path != "nested/img.png" {
		t.Fatalf("unexpected PublishStaged result: %+v", out)
	}

	// Swap dstDir to a symlink pointing at decoyDir with a same-named file:
	// rollback must refuse to follow the swapped symlink and leave decoyDir untouched.
	if err := os.MkdirAll(filepath.Join(decoyDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	decoyFile := filepath.Join(decoyDir, "nested", "img.png")
	if err := os.WriteFile(decoyFile, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	movedDst := filepath.Join(tmp, "dst-old")
	if err := os.Rename(dstDir, movedDst); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoyDir, dstDir); err != nil {
		t.Fatal(err)
	}
	if rbErr := rollback(); rbErr == nil {
		t.Fatalf("expected rollback to fail when destRoot was swapped to a symlink")
	}
	if _, statErr := os.Stat(decoyFile); statErr != nil {
		t.Fatalf("decoy file was deleted through swapped symlink: %v", statErr)
	}
}

func TestRollbackRejectsRealDirectorySwapAndNeverCreatesDirs(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	for _, d := range []string{srcDir, dstDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(srcDir, "img.png")
	if err := os.WriteFile(src, []byte("png-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dstDir, []ArtifactSpec{
		{SourceRoot: srcDir, SourcePath: src, RelPath: "nested/img.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 4096})
	if err != nil {
		t.Fatalf("Stage error = %v", err)
	}
	_, rollback, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged error = %v", err)
	}

	// Case 1: Swap dstDir to a brand-new real directory containing a decoy nested/img.png.
	movedDst := filepath.Join(tmp, "dst-old")
	if err := os.Rename(dstDir, movedDst); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dstDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	decoyFile := filepath.Join(dstDir, "nested", "img.png")
	if err := os.WriteFile(decoyFile, []byte("precious-real-dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rbErr := rollback(); rbErr == nil {
		t.Fatalf("expected rollback to fail when destRoot was swapped to a different real directory")
	}
	if _, statErr := os.Stat(decoyFile); statErr != nil {
		t.Fatalf("decoy file inside swapped real directory was deleted: %v", statErr)
	}

	// Case 2: Swap dstDir to an empty real directory; rollback must fail and never recreate nested/.
	if err := os.RemoveAll(dstDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if rbErr := rollback(); rbErr == nil {
		t.Fatalf("expected rollback to fail on empty swapped real directory")
	}
	if _, statErr := os.Stat(filepath.Join(dstDir, "nested")); !os.IsNotExist(statErr) {
		t.Fatalf("rollback unexpectedly recreated nested directory inside swapped root")
	}
}

func TestRollbackRejectsNestedSubdirSwapAndPreservesDecoy(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	for _, d := range []string{srcDir, dstDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(srcDir, "img.png")
	if err := os.WriteFile(src, []byte("png-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dstDir, []ArtifactSpec{
		{SourceRoot: srcDir, SourcePath: src, RelPath: "nested/img.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 4096})
	if err != nil {
		t.Fatalf("Stage error = %v", err)
	}
	_, rollback, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged error = %v", err)
	}

	// Keep dstDir intact, but replace dstDir/nested with a new real directory + decoy file.
	nestedDir := filepath.Join(dstDir, "nested")
	if err := os.Rename(nestedDir, filepath.Join(tmp, "nested-old")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	decoyFile := filepath.Join(nestedDir, "img.png")
	if err := os.WriteFile(decoyFile, []byte("unrelated-user-file"), 0o644); err != nil {
		t.Fatal(err)
	}

	if rbErr := rollback(); rbErr == nil {
		t.Fatalf("expected rollback to fail when intermediate directory was swapped")
	}
	if data, readErr := os.ReadFile(decoyFile); readErr != nil || string(data) != "unrelated-user-file" {
		t.Fatalf("decoy file inside swapped nested directory was altered or deleted: data=%q err=%v", string(data), readErr)
	}
}

func TestPublishStagedFailsIfNestedSubdirSwappedAfterStage(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	for _, d := range []string{srcDir, dstDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(srcDir, "img.png")
	if err := os.WriteFile(src, []byte("png-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dstDir, []ArtifactSpec{
		{SourceRoot: srcDir, SourcePath: src, RelPath: "nested/img.png", MIME: "image/png"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 4096})
	if err != nil {
		t.Fatalf("Stage error = %v", err)
	}

	// Rename dst/nested away and replace it with a brand-new directory before PublishStaged.
	movedDir := filepath.Join(tmp, "nested-moved")
	nestedDir := filepath.Join(dstDir, "nested")
	if err := os.Rename(nestedDir, movedDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, _, err := PublishStaged(batch); err == nil {
		t.Fatalf("expected PublishStaged to fail when nested subdir was swapped after Stage")
	}
	if _, statErr := os.Stat(filepath.Join(movedDir, "img.png")); !os.IsNotExist(statErr) {
		t.Fatalf("artifact must not be published into moved directory, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(nestedDir, "img.png")); !os.IsNotExist(statErr) {
		t.Fatalf("artifact must not be published into replacement directory, statErr=%v", statErr)
	}
}

func TestPublishStagedRejectsSwappedStagedTempSymlink(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	dstDir := filepath.Join(tmp, "dst")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(srcDir, "a.txt")
	if err := os.WriteFile(srcFile, []byte("legit"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(tmp, "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dstDir, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcFile, RelPath: "a.txt", MIME: "text/plain"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage error = %v", err)
	}
	stagedPath := filepath.Join(dstDir, batch.items[0].stagedName)
	if err := os.Remove(stagedPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, stagedPath); err != nil {
		t.Fatal(err)
	}

	if _, _, err := PublishStaged(batch); err == nil {
		t.Fatalf("expected PublishStaged to reject staged temp file replaced with symlink")
	}
	if _, statErr := os.Lstat(filepath.Join(dstDir, "a.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("final artifact must not exist after staged temp swap, statErr=%v", statErr)
	}
}

func TestRemoveMovedRefusesToDeleteSwappedFile(t *testing.T) {
	tmp := t.TempDir()
	dstDir := filepath.Join(tmp, "dst")
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dirRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dirRoot.Close() }()

	origPath := filepath.Join(dstDir, "a.txt")
	if err := os.WriteFile(origPath, []byte("orig"), 0o644); err != nil {
		t.Fatal(err)
	}
	origInfo, err := dirRoot.Lstat("a.txt")
	if err != nil {
		t.Fatal(err)
	}

	// Atomically replace a.txt with an unrelated file (guaranteed new inode) before rollback runs.
	replPath := filepath.Join(dstDir, "replacement.txt")
	if err := os.WriteFile(replPath, []byte("replacement"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replPath, origPath); err != nil {
		t.Fatal(err)
	}

	err = removeMoved([]movedItem{{dirRoot: dirRoot, finalName: "a.txt", relPath: "a.txt", fileInfo: origInfo}})
	if err == nil {
		t.Fatalf("expected removeMoved to report residual when file inode changed")
	}
	got, readErr := os.ReadFile(origPath)
	if readErr != nil || string(got) != "replacement" {
		t.Fatalf("replacement file must remain intact after rollback refusal, got=%q err=%v", string(got), readErr)
	}
}

func TestRollbackNestedDirsAndRenamedParentResidual(t *testing.T) {
	limits := Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 4096}
	srcDir := t.TempDir()
	srcA := filepath.Join(srcDir, "a.txt")
	if err := os.WriteFile(srcA, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Nested newly created directories should all be pruned deepest-first on rollback.
	root1 := t.TempDir()
	batch1, err := Stage(root1, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcA,
		RelPath:    "newdir/sub/a.txt",
	}}, limits)
	if err != nil {
		t.Fatalf("Stage nested error = %v", err)
	}
	_, rb1, err := PublishStaged(batch1)
	if err != nil {
		t.Fatalf("PublishStaged nested error = %v", err)
	}
	if err := rb1(); err != nil {
		t.Fatalf("rollback nested error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root1, "newdir")); !os.IsNotExist(statErr) {
		t.Fatalf("expected outer newly created dir newdir to be removed on rollback, statErr = %v", statErr)
	}

	// 2. Renaming a published parent directory before rollback must report an unverified residual.
	root2 := t.TempDir()
	batch2, err := Stage(root2, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcA,
		RelPath:    "dir/sub/b.txt",
	}}, limits)
	if err != nil {
		t.Fatalf("Stage rename error = %v", err)
	}
	_, rb2, err := PublishStaged(batch2)
	if err != nil {
		t.Fatalf("PublishStaged rename error = %v", err)
	}
	if err := os.Rename(filepath.Join(root2, "dir"), filepath.Join(root2, "dir_moved")); err != nil {
		t.Fatalf("Rename error = %v", err)
	}
	if err := rb2(); err == nil {
		t.Fatalf("expected rollback to report residual when parent directory was renamed")
	}
}

func TestCleanupAndRollbackReportResidualDirectoryErrors(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "a.txt")
	if err := os.WriteFile(srcFile, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(destDir, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcFile, RelPath: "nested/a.txt"}}, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// Inject an extra file into the newly created directory so pruning fails with non-empty residual error.
	if err := os.WriteFile(filepath.Join(destDir, "nested", "extra.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cleanupErr := batch.Cleanup(); cleanupErr == nil || !strings.Contains(cleanupErr.Error(), "nested") {
		t.Fatalf("expected Cleanup to report residual directory 'nested', got %v", cleanupErr)
	}

	// Same check for post-publish rollback when created dir cannot be removed.
	destDir2 := t.TempDir()
	_, rollback, err := StageAndPublish(destDir2, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcFile, RelPath: "sub/a.txt"}}, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(destDir2, "sub", "extra.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rbErr := rollback(); rbErr == nil || !strings.Contains(rbErr.Error(), "sub") {
		t.Fatalf("expected rollback to report residual directory 'sub', got %v", rbErr)
	}
}

func TestConcurrentStageAndCleanupSharedSubdir(t *testing.T) {
	dest := t.TempDir()
	srcDir := t.TempDir()
	srcA := filepath.Join(srcDir, "a.bin")
	srcB := filepath.Join(srcDir, "b.bin")
	if err := os.WriteFile(srcA, []byte("payload-a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcB, []byte("payload-b"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Subcase 1: Batch A creates shared/sub, Batch B stages into shared/sub,
	// Batch A cleans up (must succeed without unlinking or false ENOTEMPTY),
	// then Batch B publishes cleanly.
	batchA, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcA, RelPath: "shared/sub/a.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	batchB, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcB, RelPath: "shared/sub/b.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	if err := batchA.Cleanup(); err != nil {
		t.Fatalf("Cleanup A should defer shared dir without error, got: %v", err)
	}
	published, _, err := PublishStaged(batchB)
	if err != nil {
		t.Fatalf("PublishStaged B after A cleanup: %v", err)
	}
	if len(published) != 1 || published[0].Path != "shared/sub/b.bin" {
		t.Fatalf("unexpected published: %+v", published)
	}

	// Subcase 2: Both batches fail; deferred dir created by A is pruned when B cleans up.
	batchC, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcA, RelPath: "orphan/deep/c.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage C: %v", err)
	}
	batchD, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcB, RelPath: "orphan/deep/d.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage D: %v", err)
	}
	if err := batchC.Cleanup(); err != nil {
		t.Fatalf("Cleanup C: %v", err)
	}
	if err := batchD.Cleanup(); err != nil {
		t.Fatalf("Cleanup D: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "orphan")); !os.IsNotExist(statErr) {
		t.Fatalf("expected deferred orphan dir to be pruned after last batch cleanup, statErr=%v", statErr)
	}
}

func TestRollbackPrunesAdoptedDeferredSharedDirs(t *testing.T) {
	dest := t.TempDir()
	srcDir := t.TempDir()
	srcA := filepath.Join(srcDir, "a.bin")
	srcB := filepath.Join(srcDir, "b.bin")
	if err := os.WriteFile(srcA, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcB, []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Batch A creates shared/, Batch B stages deeper into shared/sub/.
	batchA, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcA, RelPath: "shared/a.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	batchB, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcB, RelPath: "shared/sub/b.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	// Batch A fails and defers pruning of shared/ because Batch B is active.
	if err := batchA.Cleanup(); err != nil {
		t.Fatalf("Cleanup A: %v", err)
	}
	// Batch B publishes successfully (adopting shared/), then rolls back.
	_, rollbackB, err := PublishStaged(batchB)
	if err != nil {
		t.Fatalf("PublishStaged B: %v", err)
	}
	if err := rollbackB(); err != nil {
		t.Fatalf("rollback B: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "shared")); !os.IsNotExist(statErr) {
		t.Fatalf("expected adopted shared/ dir to be pruned after rollback B, statErr=%v", statErr)
	}
}

func TestConcurrentPublishBeforeCreatorCleanupNoFalseResidual(t *testing.T) {
	dest := t.TempDir()
	srcDir := t.TempDir()
	srcA := filepath.Join(srcDir, "a.bin")
	srcB := filepath.Join(srcDir, "b.bin")
	if err := os.WriteFile(srcA, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcB, []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Batch A creates shared/, Batch B stages into shared/sub/b.bin.
	batchA, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcA, RelPath: "shared/a.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	batchB, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcB, RelPath: "shared/sub/b.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	// Batch B publishes FIRST (claiming ownership of shared/ and shared/sub/).
	_, rollbackB, err := PublishStaged(batchB)
	if err != nil {
		t.Fatalf("PublishStaged B: %v", err)
	}
	// Batch A then fails and runs Cleanup: must NOT attempt to rmdir shared/ or report ENOTEMPTY.
	if err := batchA.Cleanup(); err != nil {
		t.Fatalf("Cleanup A after B published should succeed with nil, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "shared", "sub", "b.bin")); err != nil {
		t.Fatalf("expected published artifact b.bin to remain intact, err=%v", err)
	}
	// Rolling back B must still prune both shared/sub/ and shared/.
	if err := rollbackB(); err != nil {
		t.Fatalf("rollback B: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "shared")); !os.IsNotExist(statErr) {
		t.Fatalf("expected shared/ to be pruned after rollback B, statErr=%v", statErr)
	}
}

func TestSharedAncestorPublishRollbackBothOrders(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rollbackAB bool
	}{
		{name: "rollback_A_then_B", rollbackAB: true},
		{name: "rollback_B_then_A", rollbackAB: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			srcDir := t.TempDir()
			srcA := filepath.Join(srcDir, "a.bin")
			srcB := filepath.Join(srcDir, "b.bin")
			if err := os.WriteFile(srcA, []byte("a"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(srcB, []byte("b"), 0o644); err != nil {
				t.Fatal(err)
			}

			// Batch A creates shared/ and shared/sub/; Batch B reuses shared/ and creates shared/other/.
			batchA, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcA, RelPath: "shared/sub/a.bin", MIME: "application/octet-stream"}}, Limits{})
			if err != nil {
				t.Fatalf("Stage A: %v", err)
			}
			batchB, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcB, RelPath: "shared/other/b.bin", MIME: "application/octet-stream"}}, Limits{})
			if err != nil {
				t.Fatalf("Stage B: %v", err)
			}
			_, rollbackA, err := PublishStaged(batchA)
			if err != nil {
				t.Fatalf("PublishStaged A: %v", err)
			}
			_, rollbackB, err := PublishStaged(batchB)
			if err != nil {
				t.Fatalf("PublishStaged B: %v", err)
			}

			if tc.rollbackAB {
				if err := rollbackA(); err != nil {
					t.Fatalf("rollback A first should not hit ENOTEMPTY on shared/: %v", err)
				}
				if _, err := os.Stat(filepath.Join(dest, "shared", "other", "b.bin")); err != nil {
					t.Fatalf("expected B artifact intact after A rollback: %v", err)
				}
				if err := rollbackB(); err != nil {
					t.Fatalf("rollback B second: %v", err)
				}
			} else {
				if err := rollbackB(); err != nil {
					t.Fatalf("rollback B first should not hit ENOTEMPTY on shared/: %v", err)
				}
				if _, err := os.Stat(filepath.Join(dest, "shared", "sub", "a.bin")); err != nil {
					t.Fatalf("expected A artifact intact after B rollback: %v", err)
				}
				if err := rollbackA(); err != nil {
					t.Fatalf("rollback A second: %v", err)
				}
			}
			if _, statErr := os.Stat(filepath.Join(dest, "shared")); !os.IsNotExist(statErr) {
				t.Fatalf("expected shared/ to be pruned after both rollbacks, statErr=%v", statErr)
			}
		})
	}
}

func TestParallelStagePublishRollbackRaceAndReclamation(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "payload.bin")
	if err := os.WriteFile(srcFile, []byte("parallel-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	const rounds = 4
	start := make(chan struct{})
	errCh := make(chan error, workers*rounds)
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for r := 0; r < rounds; r++ {
				rel := filepath.ToSlash(filepath.Join("shared", fmt.Sprintf("w%d", id), fmt.Sprintf("r%d.bin", r)))
				batch, sErr := Stage(dest, []ArtifactSpec{{
					SourceRoot: srcDir,
					SourcePath: srcFile,
					RelPath:    rel,
					MIME:       "application/octet-stream",
				}}, Limits{})
				if sErr != nil {
					errCh <- fmt.Errorf("w%d r%d Stage: %w", id, r, sErr)
					return
				}
				if (id+r)%2 == 0 {
					if cErr := batch.Cleanup(); cErr != nil {
						errCh <- fmt.Errorf("w%d r%d Cleanup: %w", id, r, cErr)
						return
					}
				} else {
					_, rb, pErr := PublishStaged(batch)
					if pErr != nil {
						errCh <- fmt.Errorf("w%d r%d PublishStaged: %w", id, r, pErr)
						return
					}
					if rErr := rb(); rErr != nil {
						errCh <- fmt.Errorf("w%d r%d rollback: %w", id, r, rErr)
						return
					}
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	close(errCh)

	for e := range errCh {
		t.Fatalf("parallel worker failed: %v", e)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "shared")); !os.IsNotExist(statErr) {
		t.Fatalf("expected shared/ to be fully pruned after parallel workers finish, statErr=%v", statErr)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] to be reclaimed when idle", canonicalDest)
	}
}

func TestRollbackRootMismatchReleasesTrackedState(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "dest")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "a.bin")
	if err := os.WriteFile(srcFile, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "shared/a.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	_, rb, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged: %v", err)
	}

	// Replace dest with a brand new directory (rename old away first so Linux
	// cannot recycle the freed inode number on immediate Mkdir).
	if err := os.Rename(dest, filepath.Join(parent, "dest-old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}

	// Rollback must refuse due to inode mismatch AND release tracked state.
	if err := rb(); err == nil || !strings.Contains(err.Error(), "destination root inode changed") {
		t.Fatalf("expected rollback to fail on replaced destination root inode, got: %v", err)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] to be reclaimed after root-mismatch rollback", canonicalDest)
	}

	// Subsequent Stage+Cleanup on recreated root must cleanly prune newly created shared/.
	batch2, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "shared/b.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage2 on recreated root: %v", err)
	}
	if err := batch2.Cleanup(); err != nil {
		t.Fatalf("Cleanup2 on recreated root: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "shared")); !os.IsNotExist(statErr) {
		t.Fatalf("expected shared/ on recreated root to be pruned, statErr=%v", statErr)
	}
}

func TestStageAndCommitReclaimsTrackedState(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "img.bin")
	if err := os.WriteFile(srcFile, []byte("committed"), 0o644); err != nil {
		t.Fatal(err)
	}

	arts, err := StageAndCommit(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "nested/deep/img.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil || len(arts) != 1 {
		t.Fatalf("StageAndCommit = (%v, %v)", arts, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "nested", "deep", "img.bin")); err != nil {
		t.Fatalf("expected published file to exist: %v", err)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] to be reclaimed after StageAndCommit", canonicalDest)
	}
}

func TestPublishStagedCommitReclaimsTrackedState(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "img.bin")
	if err := os.WriteFile(srcFile, []byte("committed"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "sub/img.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if _, _, err := PublishStaged(batch); err != nil {
		t.Fatalf("PublishStaged: %v", err)
	}
	batch.Commit()
	batch.Commit() // idempotent second call
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] to be reclaimed after batch.Commit()", canonicalDest)
	}
}

func TestConcurrentDoubleRollbackWithSharedPublishedAncestor(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcA := filepath.Join(srcDir, "a.bin")
	srcB := filepath.Join(srcDir, "b.bin")
	if err := os.WriteFile(srcA, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcB, []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}

	batchA, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcA, RelPath: "shared/sub/a.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	batchB, err := Stage(dest, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: srcB, RelPath: "shared/other/b.bin", MIME: "application/octet-stream"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	_, rollbackA, err := PublishStaged(batchA)
	if err != nil {
		t.Fatalf("PublishStaged A: %v", err)
	}
	_, rollbackB, err := PublishStaged(batchB)
	if err != nil {
		t.Fatalf("PublishStaged B: %v", err)
	}

	// Invoke rollbackA concurrently from 8 goroutines; pubRefs must only decrement once.
	const callers = 8
	start := make(chan struct{})
	errCh := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errCh <- rollbackA()
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			t.Fatalf("concurrent rollbackA returned error: %v", e)
		}
	}

	// Batch B's artifact must remain intact, and rolling back B must prune shared/ and reclaim state.
	if _, err := os.Stat(filepath.Join(dest, "shared", "other", "b.bin")); err != nil {
		t.Fatalf("expected B artifact intact after concurrent rollbackA: %v", err)
	}
	if err := rollbackB(); err != nil {
		t.Fatalf("rollbackB failed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "shared")); !os.IsNotExist(statErr) {
		t.Fatalf("expected shared/ pruned after rollbackB, statErr=%v", statErr)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] reclaimed after both rollbacks", canonicalDest)
	}
}

func TestCommitThenRollbackIsNoOpAndConcurrentCommitRollback(t *testing.T) {
	t.Run("commit_then_rollback_preserves_artifact", func(t *testing.T) {
		dest := t.TempDir()
		canonicalDest, err := filepath.EvalSymlinks(dest)
		if err != nil {
			t.Fatalf("EvalSymlinks: %v", err)
		}
		srcDir := t.TempDir()
		srcFile := filepath.Join(srcDir, "a.bin")
		if err := os.WriteFile(srcFile, []byte("keep-me"), 0o644); err != nil {
			t.Fatal(err)
		}

		batch, err := Stage(dest, []ArtifactSpec{{
			SourceRoot: srcDir,
			SourcePath: srcFile,
			RelPath:    "committed/sub/a.bin",
			MIME:       "application/octet-stream",
		}}, Limits{})
		if err != nil {
			t.Fatalf("Stage: %v", err)
		}
		_, rb, err := PublishStaged(batch)
		if err != nil {
			t.Fatalf("PublishStaged: %v", err)
		}

		batch.Commit()
		if err := rb(); err != nil {
			t.Fatalf("rollback after Commit returned error: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "committed", "sub", "a.bin"))
		if err != nil {
			t.Fatalf("expected committed artifact to remain intact after rollback: %v", err)
		}
		if string(got) != "keep-me" {
			t.Fatalf("unexpected committed content %q", string(got))
		}
		rootStatesMu.Lock()
		_, stillPresent := rootStates[canonicalDest]
		rootStatesMu.Unlock()
		if stillPresent {
			t.Fatalf("expected rootStates[%q] reclaimed after Commit+rollback", canonicalDest)
		}
	})

	t.Run("concurrent_commit_and_rollback", func(t *testing.T) {
		for round := 0; round < 6; round++ {
			dest := t.TempDir()
			canonicalDest, err := filepath.EvalSymlinks(dest)
			if err != nil {
				t.Fatalf("EvalSymlinks: %v", err)
			}
			srcDir := t.TempDir()
			srcFile := filepath.Join(srcDir, "a.bin")
			if err := os.WriteFile(srcFile, []byte("race-data"), 0o644); err != nil {
				t.Fatal(err)
			}

			batch, err := Stage(dest, []ArtifactSpec{{
				SourceRoot: srcDir,
				SourcePath: srcFile,
				RelPath:    "race/sub/a.bin",
				MIME:       "application/octet-stream",
			}}, Limits{})
			if err != nil {
				t.Fatalf("Stage: %v", err)
			}
			_, rb, err := PublishStaged(batch)
			if err != nil {
				t.Fatalf("PublishStaged: %v", err)
			}

			start := make(chan struct{})
			errCh := make(chan error, 4)
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					batch.Commit()
				}()
				go func() {
					defer wg.Done()
					<-start
					errCh <- rb()
				}()
			}
			close(start)
			wg.Wait()
			close(errCh)
			for e := range errCh {
				if e != nil {
					t.Fatalf("round %d concurrent rollback error: %v", round, e)
				}
			}

			// Either Commit won (file exists) or rollback won (dir cleanly pruned).
			_, fileErr := os.Stat(filepath.Join(dest, "race", "sub", "a.bin"))
			_, dirErr := os.Stat(filepath.Join(dest, "race"))
			if fileErr != nil && (!os.IsNotExist(fileErr) || !os.IsNotExist(dirErr)) {
				t.Fatalf("round %d inconsistent post-race state: fileErr=%v dirErr=%v", round, fileErr, dirErr)
			}
			rootStatesMu.Lock()
			_, stillPresent := rootStates[canonicalDest]
			rootStatesMu.Unlock()
			if stillPresent {
				t.Fatalf("round %d expected rootStates[%q] reclaimed", round, canonicalDest)
			}
		}
	})
}

func TestCleanupRetryAfterResidualFailure(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "a.bin")
	if err := os.WriteFile(srcFile, []byte("staged"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "nested/sub/a.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}

	blocker := filepath.Join(dest, "nested", "sub", "blocker.txt")
	if err := os.WriteFile(blocker, []byte("hold"), 0o644); err != nil {
		t.Fatal(err)
	}

	// First Cleanup removes staged temp file but fails pruning non-empty dirs.
	if err := batch.Cleanup(); err == nil {
		t.Fatalf("expected Cleanup to fail while blocker exists")
	}
	// PublishStaged must refuse a batch whose Cleanup already started.
	if _, _, err := PublishStaged(batch); err == nil {
		t.Fatalf("expected PublishStaged to reject partially cleaned batch")
	}
	// Retry while blocker still exists must keep returning residual error (not nil).
	if err := batch.Cleanup(); err == nil {
		t.Fatalf("expected second Cleanup retry to still fail while blocker exists")
	}

	// Removing blocker allows retry to prune nested/ and reclaim rootStates.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := batch.Cleanup(); err != nil {
		t.Fatalf("expected Cleanup retry after removing blocker to succeed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "nested")); !os.IsNotExist(statErr) {
		t.Fatalf("expected nested/ to be pruned after Cleanup retry, statErr=%v", statErr)
	}
	if err := batch.Cleanup(); err != nil {
		t.Fatalf("expected idempotent Cleanup after success to return nil: %v", err)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] reclaimed after Cleanup retry", canonicalDest)
	}
}

func TestRollbackRetryAfterENOTEMPTYBlocker(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "a.bin")
	if err := os.WriteFile(srcFile, []byte("published"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "nested/sub/a.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	_, rb, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged: %v", err)
	}

	blocker := filepath.Join(dest, "nested", "sub", "blocker.txt")
	if err := os.WriteFile(blocker, []byte("hold"), 0o644); err != nil {
		t.Fatal(err)
	}

	// First rollback removes a.bin but fails pruning nested/sub due to blocker.
	if err := rb(); err == nil {
		t.Fatalf("expected rollback to fail while blocker exists")
	}
	if _, statErr := os.Stat(filepath.Join(dest, "nested", "sub", "a.bin")); !os.IsNotExist(statErr) {
		t.Fatalf("expected published a.bin to be removed on first rollback, statErr=%v", statErr)
	}
	// Retry while blocker still exists must continue returning residual error.
	if err := rb(); err == nil {
		t.Fatalf("expected second rollback retry to still fail while blocker exists")
	}

	// Removing blocker allows retry to prune nested/ and reclaim rootStates.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := rb(); err != nil {
		t.Fatalf("expected rollback retry after removing blocker to succeed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "nested")); !os.IsNotExist(statErr) {
		t.Fatalf("expected nested/ to be pruned after rollback retry, statErr=%v", statErr)
	}
	if err := rb(); err != nil {
		t.Fatalf("expected idempotent rollback after success to return nil: %v", err)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] reclaimed after rollback retry", canonicalDest)
	}
}

func TestCommittedAncestorNotPrunedBySiblingCleanupOrRollback(t *testing.T) {
	for _, tc := range []struct {
		name           string
		publishSibling bool
	}{
		{name: "sibling_cleanup_after_commit", publishSibling: false},
		{name: "sibling_rollback_after_commit", publishSibling: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			canonicalDest, err := filepath.EvalSymlinks(dest)
			if err != nil {
				t.Fatalf("EvalSymlinks: %v", err)
			}
			srcDir := t.TempDir()
			srcA := filepath.Join(srcDir, "a.bin")
			srcB := filepath.Join(srcDir, "b.bin")
			if err := os.WriteFile(srcA, []byte("committed-a"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(srcB, []byte("sibling-b"), 0o644); err != nil {
				t.Fatal(err)
			}

			batchA, err := Stage(dest, []ArtifactSpec{{
				SourceRoot: srcDir,
				SourcePath: srcA,
				RelPath:    "shared/a.bin",
				MIME:       "application/octet-stream",
			}}, Limits{})
			if err != nil {
				t.Fatalf("Stage A: %v", err)
			}
			batchB, err := Stage(dest, []ArtifactSpec{{
				SourceRoot: srcDir,
				SourcePath: srcB,
				RelPath:    "shared/sub/b.bin",
				MIME:       "application/octet-stream",
			}}, Limits{})
			if err != nil {
				t.Fatalf("Stage B: %v", err)
			}

			if _, _, err := PublishStaged(batchA); err != nil {
				t.Fatalf("PublishStaged A: %v", err)
			}
			if tc.publishSibling {
				_, rbB, err := PublishStaged(batchB)
				if err != nil {
					t.Fatalf("PublishStaged B: %v", err)
				}
				batchA.Commit()
				if err := rbB(); err != nil {
					t.Fatalf("sibling rollback after A commit must not hit ENOTEMPTY: %v", err)
				}
			} else {
				batchA.Commit()
				if err := batchB.Cleanup(); err != nil {
					t.Fatalf("sibling Cleanup after A commit must not hit ENOTEMPTY: %v", err)
				}
				if !batchB.closed || batchB.destRoot != nil {
					t.Fatalf("expected batchB closed and destRoot nil after Cleanup")
				}
			}

			// Deeper child dir created for B must be pruned, while committed A remains intact.
			if _, statErr := os.Stat(filepath.Join(dest, "shared", "sub")); !os.IsNotExist(statErr) {
				t.Fatalf("expected shared/sub to be pruned, statErr=%v", statErr)
			}
			got, err := os.ReadFile(filepath.Join(dest, "shared", "a.bin"))
			if err != nil || string(got) != "committed-a" {
				t.Fatalf("expected committed shared/a.bin intact, got=(%q, %v)", string(got), err)
			}
			rootStatesMu.Lock()
			_, stillPresent := rootStates[canonicalDest]
			rootStatesMu.Unlock()
			if stillPresent {
				t.Fatalf("expected rootStates[%q] reclaimed", canonicalDest)
			}
		})
	}
}

func TestStageFailureWithCleanupBlockerReleasesHandlesAndState(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcA := filepath.Join(srcDir, "a.bin")
	if err := os.WriteFile(srcA, []byte("staged-a"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Seed a tracked directory with an external blocker so Stage's internal
	// discardCleanup() encounters ENOTEMPTY when rolling back item 1 after item 2 fails.
	seed, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcA,
		RelPath:    "nested/sub/seed.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage seed: %v", err)
	}
	blocker := filepath.Join(dest, "nested", "sub", "blocker.txt")
	if err := os.WriteFile(blocker, []byte("hold"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := seed.Cleanup(); err == nil {
		t.Fatalf("expected seed.Cleanup to fail due to blocker")
	}
	// Close seed's handles via discardCleanup on the second Stage failure path.
	if err := seed.discardCleanup(); err == nil {
		t.Fatalf("expected seed.discardCleanup to still report residual ENOTEMPTY")
	}
	if !seed.closed || seed.destRoot != nil || len(seed.items) != 0 {
		t.Fatalf("expected discardCleanup to close handles and clear items")
	}

	// Now force an end-to-end Stage error after item 1 creates a new subdir with a
	// second tracked dir still blocked: verify Stage returns cleanup error AND
	// leaves zero leaked rootStates entries.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dest, "nested")); err != nil {
		t.Fatal(err)
	}

	// Stage item 1 into a fresh subdir, then fail item 2 with invalid path while
	// holding a pre-seeded tracked dir blocked by an external file.
	pre, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcA,
		RelPath:    "blocked/a.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage pre: %v", err)
	}
	blocker2 := filepath.Join(dest, "blocked", "keep.txt")
	if err := os.WriteFile(blocker2, []byte("hold"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Release pre's staged temp file so blocked/ stays tracked with activeRefs=0.
	if err := pre.Cleanup(); err == nil {
		t.Fatalf("expected pre.Cleanup to fail on blocker2")
	}
	// Force Stage to stage item 1 inside blocked/ and fail on item 2.
	_, stageErr := Stage(dest, []ArtifactSpec{
		{SourceRoot: srcDir, SourcePath: srcA, RelPath: "blocked/item1.bin", MIME: "application/octet-stream"},
		{SourceRoot: srcDir, SourcePath: srcA, RelPath: "../escape.bin", MIME: "application/octet-stream"},
	}, Limits{})
	if stageErr == nil || !strings.Contains(stageErr.Error(), "cleanup failed") {
		t.Fatalf("expected Stage error with cleanup failure details, got: %v", stageErr)
	}
	// Close pre's destRoot so no test-local handle remains.
	_ = pre.discardCleanup()
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] reclaimed after Stage discardCleanup", canonicalDest)
	}
}

func TestCommitAfterFailedRollbackIsNoOpAndAllowsRetry(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "a.bin")
	if err := os.WriteFile(srcFile, []byte("published"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "nested/sub/a.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	_, rb, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged: %v", err)
	}

	blocker := filepath.Join(dest, "nested", "sub", "blocker.txt")
	if err := os.WriteFile(blocker, []byte("hold"), 0o644); err != nil {
		t.Fatal(err)
	}

	// First rollback removes a.bin and fails pruning nested/sub due to blocker.
	if err := rb(); err == nil {
		t.Fatalf("expected rollback to fail due to blocker")
	}
	if _, statErr := os.Stat(filepath.Join(dest, "nested", "sub", "a.bin")); !os.IsNotExist(statErr) {
		t.Fatalf("expected a.bin already removed, statErr=%v", statErr)
	}

	// Calling Commit after rollback began mutating must be a no-op and must not
	// silence subsequent rollback retries or drop tracked state.
	batch.Commit()
	if err := rb(); err == nil {
		t.Fatalf("expected rollback retry after Commit to still report ENOTEMPTY while blocker exists")
	}

	// Removing blocker allows retry to prune nested/ and reclaim rootStates.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := rb(); err != nil {
		t.Fatalf("expected rollback retry after removing blocker to succeed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "nested")); !os.IsNotExist(statErr) {
		t.Fatalf("expected nested/ pruned after retry, statErr=%v", statErr)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] reclaimed", canonicalDest)
	}
}

func TestRollbackRetryAfterParentRenamedAwayAndRestored(t *testing.T) {
	dest := t.TempDir()
	canonicalDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "a.bin")
	if err := os.WriteFile(srcFile, []byte("published"), 0o644); err != nil {
		t.Fatal(err)
	}

	batch, err := Stage(dest, []ArtifactSpec{{
		SourceRoot: srcDir,
		SourcePath: srcFile,
		RelPath:    "nested/sub/a.bin",
		MIME:       "application/octet-stream",
	}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	_, rb, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged: %v", err)
	}

	origParent := filepath.Join(dest, "nested")
	movedParent := filepath.Join(dest, "nested_moved")
	if err := os.Rename(origParent, movedParent); err != nil {
		t.Fatal(err)
	}

	// Rollback fails because nested/ is missing; tracked dirs must stay intact.
	if err := rb(); err == nil {
		t.Fatalf("expected rollback to fail while parent directory is renamed away")
	}
	// Restore parent directory and retry rollback: file AND created dirs must be removed.
	if err := os.Rename(movedParent, origParent); err != nil {
		t.Fatal(err)
	}
	if err := rb(); err != nil {
		t.Fatalf("expected rollback retry after restoring parent to succeed: %v", err)
	}
	if _, statErr := os.Stat(origParent); !os.IsNotExist(statErr) {
		t.Fatalf("expected nested/ to be pruned after restored rollback retry, statErr=%v", statErr)
	}
	rootStatesMu.Lock()
	_, stillPresent := rootStates[canonicalDest]
	rootStatesMu.Unlock()
	if stillPresent {
		t.Fatalf("expected rootStates[%q] reclaimed after restored rollback retry", canonicalDest)
	}
}

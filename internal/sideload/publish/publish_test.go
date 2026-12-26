package publish

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func isCode(err error, want errcode.Code) bool {
	code, ok := errcode.CodeOf(err)
	return ok && code == want
}

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestStageDoesNotCreateTargetSubdirsAndPublishesCleanly(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "a.png", "png-data")
	f2 := writeTempFile(t, srcDir, "b.glb", "glb-data-123")

	batch, err := Stage(destDir, []ArtifactSpec{
		{SourceRoot: srcDir, SourcePath: f1, RelPath: "nested/dir/a.png", MIME: "image/png"},
		{SourceRoot: srcDir, SourcePath: f2, RelPath: "b.glb", MIME: "model/gltf-binary"},
	}, Limits{MaxArtifacts: 4, MaxArtifactBytes: 1024, MaxTotalBytes: 2048})
	if err != nil {
		t.Fatalf("Stage failed: %v", err)
	}

	// Stage must NOT create target subdirectories outside WithPublishGate.
	if _, statErr := os.Stat(filepath.Join(destDir, "nested")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected target subdir not to exist during Stage, got %v", statErr)
	}

	out, err := PublishStaged(batch)
	if err != nil {
		t.Fatalf("PublishStaged failed: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 published artifacts, got %d", len(out))
	}
	if out[0].Path != "nested/dir/a.png" || out[0].SizeBytes != 8 {
		t.Fatalf("unexpected artifact[0]: %+v", out[0])
	}
	got, err := os.ReadFile(filepath.Join(destDir, "nested/dir/a.png"))
	if err != nil || string(got) != "png-data" {
		t.Fatalf("unexpected published content: %q, err=%v", string(got), err)
	}
	entries, readErr := os.ReadDir(filepath.Join(destDir, stageDirName))
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("expected staging wrapper to contain 0 batch dirs after publish, got entries=%d err=%v", len(entries), readErr)
	}
}

func TestStageCleanupRemovesOnlyOwnPrivateBatchDir(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "a.txt", "alpha")
	f2 := writeTempFile(t, srcDir, "b.txt", "beta")

	b1, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: "shared/a.txt"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage b1: %v", err)
	}
	b2, err := Stage(destDir, []ArtifactSpec{{SourcePath: f2, RelPath: "shared/b.txt"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage b2: %v", err)
	}

	if err := b1.Cleanup(); err != nil {
		t.Fatalf("b1.Cleanup: %v", err)
	}
	// b1 Cleanup is idempotent.
	if err := b1.Cleanup(); err != nil {
		t.Fatalf("second b1.Cleanup: %v", err)
	}
	// b2 must still publish cleanly without interference.
	out, err := PublishStaged(b2)
	if err != nil {
		t.Fatalf("PublishStaged b2: %v", err)
	}
	if len(out) != 1 || out[0].Path != "shared/b.txt" {
		t.Fatalf("unexpected b2 output: %+v", out)
	}
	entries, readErr := os.ReadDir(filepath.Join(destDir, stageDirName))
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("expected staging wrapper to contain 0 batch dirs after cleanup/publish, got entries=%d err=%v", len(entries), readErr)
	}
}

func TestConflictCheckPreventsPartialDirectoryCreation(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "1.txt", "one")
	f2 := writeTempFile(t, srcDir, "2.txt", "two")
	writeTempFile(t, destDir, "existing.txt", "keep")

	_, err := StageAndPublish(destDir, []ArtifactSpec{
		{SourcePath: f1, RelPath: "brandnew/sub/1.txt"},
		{SourcePath: f2, RelPath: "existing.txt"},
	}, Limits{})
	if !isCode(err, errcode.PublishConflict) {
		t.Fatalf("expected PublishConflict, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(destDir, "brandnew")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected brandnew dir not to be created on pre-publish conflict, got %v", statErr)
	}
	got, err := os.ReadFile(filepath.Join(destDir, "existing.txt"))
	if err != nil || string(got) != "keep" {
		t.Fatalf("existing file was modified: %q, err=%v", string(got), err)
	}
}

func TestDestinationParentCollidesWithFileOrSymlink(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "a.txt", "data")
	writeTempFile(t, destDir, "blocked", "not-a-dir")

	_, err := StageAndPublish(destDir, []ArtifactSpec{
		{SourcePath: f1, RelPath: "blocked/a.txt"},
	}, Limits{})
	if !isCode(err, errcode.PublishConflict) {
		t.Fatalf("expected PublishConflict for file collision, got %v", err)
	}

	if runtime.GOOS != "windows" {
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(destDir, "symdir")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err = StageAndPublish(destDir, []ArtifactSpec{
			{SourcePath: f1, RelPath: "symdir/a.txt"},
		}, Limits{})
		if !isCode(err, errcode.PublishConflict) {
			t.Fatalf("expected PublishConflict for symlink parent, got %v", err)
		}
	}
}

func TestValidationAndLimits(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "a.txt", "12345")
	f2 := writeTempFile(t, srcDir, "b.txt", "67890")

	if _, err := Stage(destDir, nil, Limits{}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for empty batch, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: stageDirName + "/x.txt"}}, Limits{}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for reserved stage prefix, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: ".WORKSPACE-MCP-STAGE/x.txt"}}, Limits{}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for mixed-case reserved stage prefix, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: "../escape.txt"}}, Limits{}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for traversal, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{
		{SourcePath: f1, RelPath: "dup.txt"},
		{SourcePath: f2, RelPath: "dup.txt"},
	}, Limits{}); !isCode(err, errcode.PublishConflict) {
		t.Fatalf("expected PublishConflict for duplicate RelPath, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: "a.txt"}, {SourcePath: f2, RelPath: "b.txt"}}, Limits{MaxArtifacts: 1}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for MaxArtifacts, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: "a.txt"}}, Limits{MaxArtifactBytes: 4}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for MaxArtifactBytes, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: "a.txt"}, {SourcePath: f2, RelPath: "b.txt"}}, Limits{MaxTotalBytes: 8}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for MaxTotalBytes, got %v", err)
	}
}

func TestSourceSymlinkAndRootEscapeRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix permissions")
	}
	srcDir := t.TempDir()
	outsideDir := t.TempDir()
	destDir := t.TempDir()
	realFile := writeTempFile(t, outsideDir, "secret.txt", "secret")
	linkPath := filepath.Join(srcDir, "link.txt")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourcePath: linkPath, RelPath: "out.txt"}}, Limits{}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for symlink source, got %v", err)
	}
	if _, err := Stage(destDir, []ArtifactSpec{{SourceRoot: srcDir, SourcePath: realFile, RelPath: "out.txt"}}, Limits{}); !isCode(err, errcode.InvalidArtifact) {
		t.Fatalf("expected InvalidArtifact for SourceRoot escape, got %v", err)
	}
}

func TestStagedFileTamperingRejectedBeforePublish(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "a.txt", "hello")

	batch, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: "a.txt"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	stagedPath := filepath.Join(destDir, stageDirName, batch.batchID, batch.items[0].stagedName)
	if err := os.Rename(stagedPath, filepath.Join(srcDir, "moved-aside")); err != nil {
		t.Fatalf("rename staged aside: %v", err)
	}
	if err := os.WriteFile(stagedPath, []byte("evil!"), 0o644); err != nil {
		t.Fatalf("rewrite staged: %v", err)
	}
	_, err = PublishStaged(batch)
	if !isCode(err, errcode.ExecFailed) {
		t.Fatalf("expected ExecFailed on tampered staged file, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(destDir, "a.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("tampered file must not be published, got %v", statErr)
	}
}

func TestRootSwappedBetweenStageAndPublishRejected(t *testing.T) {
	srcDir := t.TempDir()
	parent := t.TempDir()
	destDir := filepath.Join(parent, "dest")
	movedDir := filepath.Join(parent, "moved")
	if err := os.Mkdir(destDir, 0o755); err != nil {
		t.Fatalf("mkdir dest: %v", err)
	}
	f1 := writeTempFile(t, srcDir, "a.txt", "hello")

	batch, err := Stage(destDir, []ArtifactSpec{{SourcePath: f1, RelPath: "a.txt"}}, Limits{})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := os.Rename(destDir, movedDir); err != nil {
		t.Fatalf("rename dest: %v", err)
	}
	if err := os.Mkdir(destDir, 0o755); err != nil {
		t.Fatalf("recreate dest: %v", err)
	}
	_, err = PublishStaged(batch)
	if !isCode(err, errcode.ExecFailed) {
		t.Fatalf("expected ExecFailed on root swap, got %v", err)
	}
}

func TestSyncDirChainFsyncsAllNestedAncestorsAndRollsBackOnFailure(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	writeTempFile(t, destDir, "keep/existing.txt", "stay")
	f1 := writeTempFile(t, srcDir, "a.txt", "alpha")
	f2 := writeTempFile(t, srcDir, "b.txt", "beta")

	origSync := syncDirFn
	t.Cleanup(func() { syncDirFn = origSync })

	var synced []string
	syncDirFn = func(r *os.Root) error {
		synced = append(synced, r.Name())
		return origSync(r)
	}
	out, err := StageAndPublish(destDir, []ArtifactSpec{
		{SourcePath: f1, RelPath: "a/b/c/a.txt"},
	}, Limits{})
	if err != nil || len(out) != 1 {
		t.Fatalf("StageAndPublish failed: out=%+v err=%v", out, err)
	}
	// Expect a/b/c, a/b, a, and destRoot to all be synced (4 dirs).
	if len(synced) != 4 {
		t.Fatalf("expected 4 synced dirs (a/b/c, a/b, a, root), got %d: %v", len(synced), synced)
	}

	// Now fail the very first fsync during PublishStaged and verify full in-lock rollback.
	failOnce := true
	syncDirFn = func(r *os.Root) error {
		if failOnce {
			failOnce = false
			return errors.New("injected fsync error")
		}
		return origSync(r)
	}
	_, err = StageAndPublish(destDir, []ArtifactSpec{
		{SourcePath: f2, RelPath: "keep/newsub/deep/b.txt"},
		{SourcePath: f1, RelPath: "fresh/x/y/a.txt"},
	}, Limits{})
	if !isCode(err, errcode.ExecFailed) {
		t.Fatalf("expected ExecFailed on fsync failure, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(destDir, "fresh")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected fresh dir rolled back, got %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(destDir, "keep/newsub")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected keep/newsub rolled back, got %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(destDir, "keep/existing.txt")); statErr != nil {
		t.Fatalf("pre-existing keep/existing.txt must remain intact, got %v", statErr)
	}
}

func TestConcurrentStageSerializedPublish(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "1.txt", "one")
	f2 := writeTempFile(t, srcDir, "2.txt", "two")

	var wg sync.WaitGroup
	var mu sync.Mutex
	errs := make(chan error, 2)
	run := func(src, rel string) {
		defer wg.Done()
		batch, err := Stage(destDir, []ArtifactSpec{{SourcePath: src, RelPath: rel}}, Limits{})
		if err != nil {
			errs <- err
			return
		}
		mu.Lock()
		_, err = PublishStaged(batch)
		mu.Unlock()
		errs <- err
	}
	wg.Add(2)
	go run(f1, "shared/1.txt")
	go run(f2, "shared/2.txt")
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent stage + serialized publish failed: %v", err)
		}
	}
	for _, rel := range []string{"shared/1.txt", "shared/2.txt"} {
		if _, err := os.Stat(filepath.Join(destDir, rel)); err != nil {
			t.Fatalf("expected %s to exist: %v", rel, err)
		}
	}
}

func TestIdentityVerificationFailureRollsBackCurrentItemAndDirs(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f1 := writeTempFile(t, srcDir, "1.txt", "first")
	f2 := writeTempFile(t, srcDir, "2.txt", "second")

	origVerify := verifyPublishedFileFn
	t.Cleanup(func() { verifyPublishedFileFn = origVerify })

	calls := 0
	verifyPublishedFileFn = func(destRoot *os.Root, targetRel string, stagedInfo os.FileInfo) error {
		calls++
		if calls == 2 {
			return errors.New("injected identity mismatch")
		}
		return origVerify(destRoot, targetRel, stagedInfo)
	}

	_, err := StageAndPublish(destDir, []ArtifactSpec{
		{SourcePath: f1, RelPath: "d1/sub/1.txt"},
		{SourcePath: f2, RelPath: "d2/sub/2.txt"},
	}, Limits{})
	if !isCode(err, errcode.ExecFailed) {
		t.Fatalf("expected ExecFailed on identity verification failure, got %v", err)
	}
	for _, rel := range []string{"d1/sub/1.txt", "d2/sub/2.txt", "d1", "d2"} {
		if _, statErr := os.Stat(filepath.Join(destDir, rel)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected %q rolled back completely, got %v", rel, statErr)
		}
	}
}

func TestConcurrentStageAndCleanupNoRace(t *testing.T) {
	srcDir := t.TempDir()
	destDir := t.TempDir()
	f := writeTempFile(t, srcDir, "item.txt", "payload")

	var wg sync.WaitGroup
	var pubMu sync.Mutex
	errs := make(chan error, 80)

	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				rel := filepath.ToSlash(filepath.Join("out", string(rune('a'+id)), string(rune('0'+i))+".txt"))
				batch, err := Stage(destDir, []ArtifactSpec{{SourcePath: f, RelPath: rel}}, Limits{})
				if err != nil {
					errs <- err
					return
				}
				if i%2 == 0 {
					if cErr := batch.Cleanup(); cErr != nil {
						errs <- cErr
						return
					}
					continue
				}
				pubMu.Lock()
				_, pErr := PublishStaged(batch)
				pubMu.Unlock()
				if pErr != nil {
					errs <- pErr
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Stage/Cleanup/Publish failed: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(destDir, stageDirName))
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected 0 residual batch dirs, got %d (err=%v)", len(entries), err)
	}
}

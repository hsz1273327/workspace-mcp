package subagent

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestRecoverBaselineOnSnapshotErrorPreservesGitObjects(t *testing.T) {
	repo := t.TempDir()
	packFile := filepath.Join(repo, ".git", "objects", "pack", "pack-deadbeef.pack")
	looseFile := filepath.Join(repo, ".git", "objects", "ab", "cdef0123456789")
	alternatesFile := filepath.Join(repo, ".git", "objects", "info", "alternates")
	headFile := filepath.Join(repo, ".git", "HEAD")
	keepFile := filepath.Join(repo, "docs", "keep.md")

	for path, content := range map[string]string{
		packFile:       "PACKDATA",
		looseFile:      "LOOSEOBJ",
		alternatesFile: "/srv/shared/objects\n",
		headFile:       "ref: refs/heads/main\n",
		keepFile:       "original\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Simulate an unauthorized write outside allowed paths before emergency recovery runs.
	rogueFile := filepath.Join(repo, "unauthorized.txt")
	if err := os.WriteFile(rogueFile, []byte("rogue"), 0o644); err != nil {
		t.Fatalf("write rogue file: %v", err)
	}
	if err := os.WriteFile(keepFile, []byte("tampered\n"), 0o644); err != nil {
		t.Fatalf("tamper keepFile: %v", err)
	}

	audit := recoverBaselineOnSnapshotError(snap, repo, []string{"allowed/**"}, nil)
	if audit == nil {
		t.Fatalf("expected non-nil audit")
	}
	if _, err := os.Stat(rogueFile); !os.IsNotExist(err) {
		t.Fatalf("expected rogueFile to be removed during emergency recovery, err=%v", err)
	}

	// Baseline .git/objects files MUST survive emergency recovery intact.
	for path, want := range map[string]string{
		packFile:       "PACKDATA",
		looseFile:      "LOOSEOBJ",
		alternatesFile: "/srv/shared/objects\n",
		headFile:       "ref: refs/heads/main\n",
		keepFile:       "original\n",
	} {
		got, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("expected %s to survive recovery, read err=%v", path, readErr)
		}
		if string(got) != want {
			t.Fatalf("%s content mismatch: got %q, want %q", path, string(got), want)
		}
	}
}

func TestRecoverBaselineOnSnapshotErrorPreservesBaselineOtherEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("FIFO not supported on Windows")
	}
	repo := t.TempDir()
	fifoPath := filepath.Join(repo, "existing.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if _, ok := snap.other["existing.fifo"]; !ok {
		t.Fatalf("expected existing.fifo in snap.other")
	}

	_ = recoverBaselineOnSnapshotError(snap, repo, []string{"allowed/**"}, nil)
	if _, err := os.Lstat(fifoPath); err != nil {
		t.Fatalf("expected baseline FIFO to survive emergency recovery, err=%v", err)
	}
}

func TestValidateReviewPathsRejectsPathspecMagic(t *testing.T) {
	for _, bad := range []string{":", ":/", ":(top)", ":(top,glob)**/*.go", ":(attr:text)README.md"} {
		if _, err := ValidateReviewPaths([]string{bad}); err == nil {
			t.Fatalf("expected ValidateReviewPaths(%q) to fail", bad)
		}
	}
	got, err := ValidateReviewPaths([]string{"internal/subagent/roles.go", "docs"})
	if err != nil {
		t.Fatalf("ValidateReviewPaths valid paths failed: %v", err)
	}
	if len(got) != 2 || got[0] != "internal/subagent/roles.go" || got[1] != "docs" {
		t.Fatalf("unexpected cleaned paths: %#v", got)
	}
}

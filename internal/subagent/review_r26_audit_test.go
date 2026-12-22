package subagent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnforceWritePolicy_TracksCaseVariantRootGitDir_R26(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		t.Skip("case-sensitive filesystem test for root-level .GIT alongside .git")
	}

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".GIT"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".GIT", "note.txt"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	before, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot failed: %v", err)
	}
	if _, ok := before.skippedDirs[".GIT"]; !ok {
		t.Fatalf("expected root-level .GIT case variant to be tracked in skippedDirs, got keys=%v", before.skippedDirs)
	}

	// Mutate content inside pre-existing .GIT/ outside writable_paths.
	if err := os.WriteFile(filepath.Join(repo, ".GIT", "injected.txt"), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := EnforceWritePolicy(before, repo, []string{"src/**"}, nil)
	if err == nil {
		t.Fatalf("expected EnforceWritePolicy to fail closed on mutated skipped dir .GIT, got nil error and %+v", res)
	}
	if res == nil || !res.PolicyViolation || len(res.ViolatedPaths) == 0 {
		t.Fatalf("expected EnforceWritePolicy to detect write inside root-level .GIT/, got %+v", res)
	}
}

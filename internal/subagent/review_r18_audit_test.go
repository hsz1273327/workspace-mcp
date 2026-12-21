package subagent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestR18EmergencyRecoverySweepsDisallowedInsideNewPermittedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod 0000 snapshot-error trigger is unix-specific")
	}
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Simulate rogue subagent: create allowed docs/new/ok.md plus disallowed nested .git
	// and denied docs/secret/leak.txt inside newly created permitted dirs, then chmod
	// README.md to 0000 so post-run snapshot capture fails and triggers emergency recovery.
	if err := os.MkdirAll(filepath.Join(repo, "docs", "new", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "new", "ok.md"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "new", ".git", "config"), []byte("[core]\n\tfsmonitor = evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "docs", "secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "secret", "leak.txt"), []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(repo, "README.md"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(repo, "README.md"), 0o644) })

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, []string{"docs/secret/**", ".git", ".git/**", "**/.git", "**/.git/**"})
	if err == nil {
		t.Fatalf("expected snapshot-error failure from EnforceWritePolicy")
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true on emergency recovery")
	}
	if _, statErr := os.Stat(filepath.Join(repo, "docs", "new", ".git")); !os.IsNotExist(statErr) {
		t.Fatalf("expected docs/new/.git to be removed by emergency recovery, stat err=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(repo, "docs", "secret", "leak.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("expected docs/secret/leak.txt to be removed by emergency recovery, stat err=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(repo, "docs", "new", "ok.md")); statErr != nil {
		t.Fatalf("expected permitted docs/new/ok.md to remain, stat err=%v", statErr)
	}
	gotReadme, readErr := os.ReadFile(filepath.Join(repo, "README.md"))
	if readErr != nil || string(gotReadme) != "baseline\n" {
		t.Fatalf("expected README.md restored, got %q err=%v", string(gotReadme), readErr)
	}
}

func TestR18SkippedDirNestedGitDeterministicRollback(t *testing.T) {
	for iter := 0; iter < 15; iter++ {
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "docs", "a.md"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		snap, err := CaptureWorkspaceSnapshot(repo)
		if err != nil {
			t.Fatalf("iter %d CaptureWorkspaceSnapshot: %v", iter, err)
		}

		// Create a new skipped directory (vendor) with a nested .git directory.
		if err := os.MkdirAll(filepath.Join(repo, "vendor", ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "vendor", "lib.go"), []byte("package lib\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "vendor", ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, []string{".git", ".git/**", "**/.git", "**/.git/**"})
		if err != nil {
			t.Fatalf("iter %d unexpected incomplete rollback error: %v (unrestored=%v)", iter, err, audit.UnrestoredPaths)
		}
		if len(audit.UnrestoredPaths) != 0 {
			t.Fatalf("iter %d expected zero UnrestoredPaths, got %v", iter, audit.UnrestoredPaths)
		}
		if _, statErr := os.Stat(filepath.Join(repo, "vendor")); !os.IsNotExist(statErr) {
			t.Fatalf("iter %d expected vendor to be removed, stat err=%v", iter, statErr)
		}
	}
}

func TestR18EmergencyRecoveryBaselineSkippedDirWithNestedGit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod 0000 snapshot-error trigger is unix-specific")
	}
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "vendor", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "vendor", "lib.go"), []byte("package lib\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "vendor", ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Trigger snapshot error without touching vendor or vendor/.git.
	if err := os.Chmod(filepath.Join(repo, "README.md"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(repo, "README.md"), 0o644) })

	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, []string{".git", ".git/**", "**/.git", "**/.git/**"})
	if err == nil {
		t.Fatalf("expected snapshot-error failure from EnforceWritePolicy")
	}
	for _, p := range audit.UnrestoredPaths {
		if p == "vendor" || p == "vendor/.git" {
			t.Fatalf("unchanged baseline skipped dir %q was falsely flagged unrestored (unrestored=%v)", p, audit.UnrestoredPaths)
		}
	}
}

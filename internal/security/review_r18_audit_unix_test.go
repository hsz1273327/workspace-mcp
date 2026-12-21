//go:build unix

package security

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestR18GitMetadataReadsRejectFIFOAndOversized(t *testing.T) {
	t.Run("rejects .git FIFO pointer without blocking", func(t *testing.T) {
		repo := t.TempDir()
		fifo := filepath.Join(repo, ".git")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo .git: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			done <- ValidateRepoGitConfig(repo)
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("expected error for FIFO .git pointer, got nil")
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("ValidateRepoGitConfig blocked on FIFO .git pointer")
		}
	})

	t.Run("rejects oversized .git pointer file", func(t *testing.T) {
		repo := t.TempDir()
		big := append([]byte("gitdir: "), bytes.Repeat([]byte("a"), maxGitPointerFileBytes+128)...)
		if err := os.WriteFile(filepath.Join(repo, ".git"), big, 0o600); err != nil {
			t.Fatalf("write oversized .git: %v", err)
		}
		if err := ValidateRepoGitConfig(repo); err == nil {
			t.Fatalf("expected oversized .git pointer to be rejected")
		}
	})

	t.Run("rejects .git/commondir FIFO without blocking", func(t *testing.T) {
		repo := t.TempDir()
		dotGit := filepath.Join(repo, ".git")
		if err := os.MkdirAll(dotGit, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dotGit, "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(dotGit, "commondir"), 0o600); err != nil {
			t.Fatalf("mkfifo commondir: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			done <- ValidateRepoGitConfig(repo)
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("expected error for FIFO .git/commondir, got nil")
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("ValidateRepoGitConfig blocked on FIFO .git/commondir")
		}
	})

	t.Run("rejects .git/config FIFO and symlink without blocking", func(t *testing.T) {
		repo := t.TempDir()
		dotGit := filepath.Join(repo, ".git")
		if err := os.MkdirAll(dotGit, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(dotGit, "config"), 0o600); err != nil {
			t.Fatalf("mkfifo config: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			done <- ValidateRepoGitConfig(repo)
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("expected error for FIFO .git/config, got nil")
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("ValidateRepoGitConfig blocked on FIFO .git/config")
		}

		if err := os.Remove(filepath.Join(dotGit, "config")); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dotGit, "real_config")
		if err := os.WriteFile(target, []byte("[core]\n\trepositoryformatversion = 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dotGit, "config")); err != nil {
			t.Fatal(err)
		}
		if err := ValidateRepoGitConfig(repo); err == nil {
			t.Fatalf("expected symlinked .git/config to be rejected")
		}
		if _, err := ReadRegularFileBounded(filepath.Join(dotGit, "real_config"), maxGitConfigScanBytes); err != nil {
			t.Fatalf("expected valid regular file to succeed, got: %v", err)
		}
	})
}

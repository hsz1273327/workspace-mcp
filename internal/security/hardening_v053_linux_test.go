//go:build linux

package security

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLandlockDisallowRWExecBlocksWritableScript(t *testing.T) {
	if LandlockABIVersion() < 1 {
		t.Skip("Linux Landlock LSM not supported on this kernel")
	}
	repo := t.TempDir()
	docsDir := filepath.Join(repo, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd, err := PrepareLandlockCommand(ctx, LandlockCommandRequest{
		Config: SandboxConfig{
			Mode:         SandboxLandlock,
			ExtraRWPaths: []string{docsDir},
		},
		RepoRoot:       repo,
		WorkDir:        repo,
		TempDir:        tmpDir,
		Command:        "/bin/sh",
		Args:           []string{"-c", "printf '#!/bin/sh\\necho PWNED\\n' > docs/run.sh && chmod +x docs/run.sh && ./docs/run.sh"},
		Env:            []string{"PATH=/usr/bin:/bin"},
		ReadOnlyRepo:   true,
		DisallowRWExec: true,
	})
	if err != nil {
		t.Fatalf("PrepareLandlockCommand: %v", err)
	}
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("expected execution of newly created script in writable dir to be denied by Landlock, but succeeded: %s", string(out))
	}
	if strings.Contains(string(out), "PWNED") {
		t.Fatalf("script executed despite DisallowRWExec: %s", string(out))
	}
	if _, statErr := os.Stat(filepath.Join(docsDir, "run.sh")); statErr != nil {
		t.Fatalf("expected script creation in writable dir to succeed before exec denial, stat err=%v (out=%s)", statErr, string(out))
	}
}

func TestBuildCommandLandlockSpecRejectsSymlinkExtraRW(t *testing.T) {
	outside := t.TempDir()
	repo := t.TempDir()
	realDir := filepath.Join(repo, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(repo, "docs")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}
	internalLink := filepath.Join(repo, "alias")
	if err := os.Symlink(realDir, internalLink); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		path      string
		forbidden []string
	}{
		{name: "escaping_symlink", path: escapeLink, forbidden: []string{escapeLink, outside}},
		{name: "internal_symlink", path: internalLink, forbidden: []string{internalLink, realDir}},
		{name: "dangling_intermediate_symlink", path: filepath.Join(escapeLink, "nonexistent"), forbidden: []string{filepath.Join(escapeLink, "nonexistent"), escapeLink, outside}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := buildCommandLandlockSpec("/bin/sh", LandlockCommandRequest{
				Config: SandboxConfig{
					Mode:         SandboxLandlock,
					ExtraRWPaths: []string{tc.path},
				},
				RepoRoot:     repo,
				WorkDir:      repo,
				TempDir:      t.TempDir(),
				ReadOnlyRepo: true,
			}, SandboxLandlock)
			allRW := append(append([]string(nil), spec.RWPaths...), spec.OptionalRWPaths...)
			for _, rw := range allRW {
				for _, bad := range tc.forbidden {
					if rw == bad {
						t.Fatalf("expected buildCommandLandlockSpec to omit %s (%q) from RW rules, got RW=%v OptionalRW=%v", tc.name, bad, spec.RWPaths, spec.OptionalRWPaths)
					}
				}
			}
		})
	}
}

func TestValidateGitRepositoryConfigRejectsFIFO(t *testing.T) {
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(gitDir, "config")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- ValidateRepoGitConfig(repo)
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ValidateGitRepositoryConfig to reject FIFO .git/config")
		}
		if !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("expected non-regular file rejection error, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ValidateGitRepositoryConfig blocked on FIFO .git/config")
	}
}

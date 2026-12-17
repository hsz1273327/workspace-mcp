//go:build linux

package security

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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

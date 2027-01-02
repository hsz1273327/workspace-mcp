package task

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCheckGHVersionScript(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg not available on host")
	}

	scriptPath := filepath.Join("..", "..", "scripts", "check-gh-version.sh")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("missing %s: %v", scriptPath, err)
	}

	cases := []struct {
		name    string
		stub    string
		wantErr bool
	}{
		{name: "exact_floor", stub: "#!/bin/sh\necho 'gh version 2.73.0 (2025-05-15)'\n", wantErr: false},
		{name: "pinned_release", stub: "#!/bin/sh\necho 'gh version 2.108.0 (2026-12-20)'\necho 'https://github.com/cli/cli/releases/tag/v2.108.0'\n", wantErr: false},
		{name: "below_floor_patch", stub: "#!/bin/sh\necho 'gh version 2.72.9 (2025-05-10)'\n", wantErr: true},
		{name: "bookworm_legacy", stub: "#!/bin/sh\necho 'gh version 2.23.0+dfsg1-1 (2023-02-07)'\n", wantErr: true},
		{name: "prerelease_rejected", stub: "#!/bin/sh\necho 'gh version 2.73.0-rc1 (2025-05-14)'\n", wantErr: true},
		{name: "empty_output", stub: "#!/bin/sh\nexit 0\n", wantErr: true},
		{name: "malformed_version", stub: "#!/bin/sh\necho 'gh version dev'\n", wantErr: true},
		{name: "nonzero_exit", stub: "#!/bin/sh\necho 'gh version 2.108.0'\nexit 1\n", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stubPath := filepath.Join(dir, "fake-gh")
			if err := os.WriteFile(stubPath, []byte(tc.stub), 0o755); err != nil {
				t.Fatalf("write stub: %v", err)
			}
			cmd := exec.Command("sh", scriptPath, stubPath, "2.73.0")
			out, err := cmd.CombinedOutput()
			if tc.wantErr && err == nil {
				t.Fatalf("expected failure for %s, succeeded with output: %q", tc.name, string(out))
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected success for %s, got err=%v output=%q", tc.name, err, string(out))
			}
		})
	}
}

package task

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCheckGHVersionScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash script check is Linux/macOS only")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}

	scriptPath := filepath.Join("..", "..", "scripts", "check-gh-version.sh")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("missing check-gh-version.sh: %v", err)
	}

	cases := []struct {
		name     string
		stubBody string
		wantOK   bool
	}{
		{
			name:     "exact_floor_allowed",
			stubBody: "#!/usr/bin/env bash\necho 'gh version 2.73.0 (2025-05-19)'\n",
			wantOK:   true,
		},
		{
			name:     "newer_pinned_version_allowed",
			stubBody: "#!/usr/bin/env bash\necho 'gh version 2.108.0 (2026-12-01)'\n",
			wantOK:   true,
		},
		{
			name:     "just_below_floor_denied",
			stubBody: "#!/usr/bin/env bash\necho 'gh version 2.72.9 (2025-05-01)'\n",
			wantOK:   false,
		},
		{
			name:     "debian_bookworm_old_version_denied",
			stubBody: "#!/usr/bin/env bash\necho 'gh version 2.23.0+dfsg1-1 (2023-02-01)'\n",
			wantOK:   false,
		},
		{
			name:     "prerelease_at_floor_denied",
			stubBody: "#!/usr/bin/env bash\necho 'gh version 2.73.0-rc1 (2025-05-15)'\n",
			wantOK:   false,
		},
		{
			name:     "empty_output_denied",
			stubBody: "#!/usr/bin/env bash\nexit 0\n",
			wantOK:   false,
		},
		{
			name:     "dev_unparseable_version_denied",
			stubBody: "#!/usr/bin/env bash\necho 'gh version dev'\n",
			wantOK:   false,
		},
		{
			name:     "nonzero_exit_denied",
			stubBody: "#!/usr/bin/env bash\necho 'gh version 2.108.0'\nexit 1\n",
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stubPath := filepath.Join(dir, "gh")
			if err := os.WriteFile(stubPath, []byte(tc.stubBody), 0o755); err != nil {
				t.Fatalf("write stub gh: %v", err)
			}
			cmd := exec.Command(bashPath, scriptPath, stubPath, "2.73.0")
			out, err := cmd.CombinedOutput()
			if tc.wantOK && err != nil {
				t.Fatalf("expected version check to pass, got error: %v (output=%q)", err, string(out))
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("expected version check to fail, but it succeeded (output=%q)", string(out))
			}
		})
	}
}

package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRound38RejectsDockerLabelInjectionInRunArgs(t *testing.T) {
	cases := []struct {
		name    string
		runArgs string
	}{
		{
			name:    "long --label=devcontainer.local_folder",
			runArgs: `["--label=devcontainer.local_folder=/workspaces/github.com/org/other"]`,
		},
		{
			name:    "long --label separate value",
			runArgs: `["--label", "devcontainer.local_folder=/workspaces/github.com/org/other"]`,
		},
		{
			name:    "short -l separate value",
			runArgs: `["-l", "devcontainer.local_folder=/workspaces/github.com/org/other"]`,
		},
		{
			name:    "short -l=value",
			runArgs: `["-l=devcontainer.local_folder=/workspaces/github.com/org/other"]`,
		},
		{
			name:    "clustered short -dl",
			runArgs: `["-dl", "devcontainer.local_folder=/workspaces/github.com/org/other"]`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dcDir := filepath.Join(dir, ".devcontainer")
			if err := os.MkdirAll(dcDir, 0o755); err != nil {
				t.Fatalf("mkdir .devcontainer: %v", err)
			}
			cfg := `{"image":"debian:bookworm-slim","runArgs":` + tc.runArgs + `}`
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(cfg), 0o644); err != nil {
				t.Fatalf("write devcontainer.json: %v", err)
			}
			err := ValidateDevContainerConfig(dir)
			if err == nil || !strings.Contains(err.Error(), "label") {
				t.Fatalf("expected label injection rejection for %s, got: %v", tc.name, err)
			}
		})
	}
}

package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestValidate_RejectsTaskLogDirOverlappingWorkspaceRoot(t *testing.T) {
	t.Setenv("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URIS", "https://gemini.google.com/callback")
	examplePath := filepath.Join("..", "..", "config.example.yaml")
	baseCfg, err := loadConfigForTest(examplePath)
	if err != nil {
		t.Fatalf("loadConfigForTest(config.example.yaml) failed: %v", err)
	}

	wsRoot := filepath.Join(t.TempDir(), "workspaces")
	cases := []struct {
		name       string
		taskLogDir string
		wantErr    bool
	}{
		{name: "equal to workspace.root", taskLogDir: wsRoot, wantErr: true},
		{name: "child of workspace.root", taskLogDir: filepath.Join(wsRoot, "logs"), wantErr: true},
		{name: "parent of workspace.root", taskLogDir: filepath.Dir(wsRoot), wantErr: true},
		{name: "disjoint sibling directory", taskLogDir: filepath.Join(filepath.Dir(wsRoot), "task-logs"), wantErr: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *baseCfg
			cfg.Workspace.Root = wsRoot
			cfg.Logging.TaskLogDir = tc.taskLogDir
			err := cfg.Validate()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "logging.task_log_dir") {
					t.Fatalf("expected Validate to reject %s, got: %v", tc.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected Validate to accept %s, got: %v", tc.name, err)
			}
		})
	}
}

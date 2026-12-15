package config

import (
	"strings"
	"testing"
)

func TestApplyEnvOverrides_RejectsInvalidValues_R18(t *testing.T) {
	cases := []struct {
		envKey string
		envVal string
	}{
		{"WORKSPACE_MCP_TASKS_UI_ENABLED", "not-a-bool"},
		{"WORKSPACE_MCP_BG_TASK_RETENTION", "not-a-duration"},
		{"WORKSPACE_MCP_MAX_RETAINED_BG_TASKS", "abc"},
		{"WORKSPACE_MCP_PREVIEW_MAX_FILE_BYTES", "xyz"},
		{"WORKSPACE_MCP_SUBAGENT_DEFAULT_TIMEOUT", "invalid"},
	}

	for _, tc := range cases {
		t.Run(tc.envKey, func(t *testing.T) {
			t.Setenv(tc.envKey, tc.envVal)
			cfg := Default()
			err := applyEnvOverrides(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.envKey) {
				t.Fatalf("expected error mentioning %s for value %q, got: %v", tc.envKey, tc.envVal, err)
			}
		})
	}
}

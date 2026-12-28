package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditToolModeDefaultsEnvValidationAndCatalog(t *testing.T) {
	tmp := t.TempDir()
	baseCfg := func(mode string) *Config {
		cfg := Default()
		cfg.Workspace.Root = tmp
		cfg.Workspace.EditToolMode = mode
		cfg.Auth.Mode = "oauth"
		cfg.Auth.LocalDevBypass = true
		return cfg
	}

	t.Run("default_is_apply_patch", func(t *testing.T) {
		cfg := baseCfg("")
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate default failed: %v", err)
		}
		if EffectiveEditToolMode(cfg.Workspace.EditToolMode) != EditToolModeApplyPatch {
			t.Fatalf("EffectiveEditToolMode = %q, want %q", EffectiveEditToolMode(cfg.Workspace.EditToolMode), EditToolModeApplyPatch)
		}
		plan, err := Resolve(cfg)
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if !plan.configuredEnabled.Contains("apply_patch") {
			t.Fatal("expected apply_patch enabled in default mode")
		}
		if plan.configuredEnabled.Contains("edit_file") {
			t.Fatal("expected edit_file disabled in default apply_patch mode")
		}
	})

	t.Run("edit_file_mode_enables_only_edit_file", func(t *testing.T) {
		cfg := baseCfg("edit_file")
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate edit_file failed: %v", err)
		}
		plan, err := Resolve(cfg)
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if !plan.configuredEnabled.Contains("edit_file") {
			t.Fatal("expected edit_file enabled in edit_file mode")
		}
		if plan.configuredEnabled.Contains("apply_patch") {
			t.Fatal("expected apply_patch disabled in edit_file mode")
		}
	})

	t.Run("invalid_mode_fails_closed", func(t *testing.T) {
		cfg := baseCfg("both")
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "workspace.edit_tool_mode") {
			t.Fatalf("expected fail-closed workspace.edit_tool_mode validation error, got: %v", err)
		}
	})

	t.Run("env_override_and_yaml", func(t *testing.T) {
		cfgPath := filepath.Join(tmp, "config.yaml")
		raw := strings.Join([]string{
			"workspace:",
			"  root: " + tmp,
			"  edit_tool_mode: apply_patch",
			"auth:",
			"  mode: oauth",
			"  local_dev_bypass: true",
			"",
		}, "\n")
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("WORKSPACE_MCP_EDIT_TOOL_MODE", "  EDIT_FILE  ")
		plan, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("Load with WORKSPACE_MCP_EDIT_TOOL_MODE failed: %v", err)
		}
		if got := EffectiveEditToolMode(plan.Config().Workspace.EditToolMode); got != EditToolModeEditFile {
			t.Fatalf("EffectiveEditToolMode = %q, want %q", got, EditToolModeEditFile)
		}
		if !plan.configuredEnabled.Contains("edit_file") || plan.configuredEnabled.Contains("apply_patch") {
			t.Fatal("expected edit_file enabled and apply_patch disabled after env override")
		}
		t.Setenv("WORKSPACE_MCP_EDIT_TOOL_MODE", "invalid_tool")
		if _, err := Load(cfgPath); err == nil {
			t.Fatal("expected Load to fail closed on invalid WORKSPACE_MCP_EDIT_TOOL_MODE")
		}
	})
}

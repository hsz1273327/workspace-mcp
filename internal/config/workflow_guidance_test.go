package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExecutionWorkflowGuidanceConfigDefaultYAMLAndEnv(t *testing.T) {
	cfg := Default()
	if cfg.Execution.WorkflowGuidance.Enabled {
		t.Fatalf("expected execution.workflow_guidance.enabled default=false, got true")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `workspace:
  root: ` + dir + `
auth:
  public_origin: "https://mcp.example.com"
  mode: "cloudflare_access"
  cloudflare_access:
    team_domain: "https://test.cloudflareaccess.com"
    audience: "test-aud"
execution:
  workflow_guidance:
    enabled: true
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(%s) failed: %v", cfgPath, err)
	}
	if !loaded.Execution().WorkflowGuidance.Enabled {
		t.Fatalf("expected execution.workflow_guidance.enabled=true from YAML")
	}

	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED", "false")
	overridden, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load with env override failed: %v", err)
	}
	if overridden.Execution().WorkflowGuidance.Enabled {
		t.Fatalf("expected WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED=false to override YAML")
	}

	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED", "not-a-bool")
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected invalid WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED to fail")
	}
}

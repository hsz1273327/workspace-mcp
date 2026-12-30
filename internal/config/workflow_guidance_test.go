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
	if cfg.Execution.WorkflowGuidance.ReviewLessonReminderInterval != 4 {
		t.Fatalf("expected execution.workflow_guidance.review_lesson_reminder_interval default=4, got %d", cfg.Execution.WorkflowGuidance.ReviewLessonReminderInterval)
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
	if loaded.Execution().WorkflowGuidance.ReviewLessonReminderInterval != 4 {
		t.Fatalf("expected omitted review_lesson_reminder_interval to preserve default=4, got %d", loaded.Execution().WorkflowGuidance.ReviewLessonReminderInterval)
	}

	// Explicit YAML 0 disables the reminder without reverting to 4.
	rawZero := raw + "    review_lesson_reminder_interval: 0\n"
	if err := os.WriteFile(cfgPath, []byte(rawZero), 0o600); err != nil {
		t.Fatalf("write zero config: %v", err)
	}
	loadedZero, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(zero interval) failed: %v", err)
	}
	if loadedZero.Execution().WorkflowGuidance.ReviewLessonReminderInterval != 0 {
		t.Fatalf("expected explicit 0 interval to stay 0, got %d", loadedZero.Execution().WorkflowGuidance.ReviewLessonReminderInterval)
	}

	// Env overrides for both enabled and interval.
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED", "false")
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_REVIEW_LESSON_REMINDER_INTERVAL", "6")
	overridden, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load with env override failed: %v", err)
	}
	if overridden.Execution().WorkflowGuidance.Enabled {
		t.Fatalf("expected WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED=false to override YAML")
	}
	if overridden.Execution().WorkflowGuidance.ReviewLessonReminderInterval != 6 {
		t.Fatalf("expected env override interval=6, got %d", overridden.Execution().WorkflowGuidance.ReviewLessonReminderInterval)
	}

	// Negative interval must fail closed at startup validation.
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_REVIEW_LESSON_REMINDER_INTERVAL", "-1")
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected negative review_lesson_reminder_interval to fail validation")
	}

	// Non-integer env value must fail.
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_REVIEW_LESSON_REMINDER_INTERVAL", "abc")
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected non-integer review_lesson_reminder_interval to fail")
	}

	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_REVIEW_LESSON_REMINDER_INTERVAL", "4")
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED", "not-a-bool")
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected invalid WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED to fail")
	}
}

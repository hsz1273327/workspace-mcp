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
	if cfg.Execution.WorkflowGuidance.ConfirmationMode != "owner_check" {
		t.Fatalf("expected execution.workflow_guidance.confirmation_mode default=owner_check, got %q", cfg.Execution.WorkflowGuidance.ConfirmationMode)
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
	if loaded.Execution().WorkflowGuidance.ConfirmationMode != "owner_check" {
		t.Fatalf("expected omitted confirmation_mode to preserve default=owner_check, got %q", loaded.Execution().WorkflowGuidance.ConfirmationMode)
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

	// Explicit YAML confirmation_mode=auto_run parses cleanly.
	rawAutoRun := raw + "    confirmation_mode: \"auto_run\"\n"
	if err := os.WriteFile(cfgPath, []byte(rawAutoRun), 0o600); err != nil {
		t.Fatalf("write auto_run config: %v", err)
	}
	loadedAutoRun, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(auto_run) failed: %v", err)
	}
	if loadedAutoRun.Execution().WorkflowGuidance.ConfirmationMode != "auto_run" {
		t.Fatalf("expected YAML confirmation_mode=auto_run, got %q", loadedAutoRun.Execution().WorkflowGuidance.ConfirmationMode)
	}

	// Env overrides for enabled, confirmation_mode, and interval.
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED", "false")
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_CONFIRMATION_MODE", "owner_check")
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_REVIEW_LESSON_REMINDER_INTERVAL", "6")
	overridden, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load with env override failed: %v", err)
	}
	if overridden.Execution().WorkflowGuidance.Enabled {
		t.Fatalf("expected WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED=false to override YAML")
	}
	if overridden.Execution().WorkflowGuidance.ConfirmationMode != "owner_check" {
		t.Fatalf("expected WORKSPACE_MCP_WORKFLOW_GUIDANCE_CONFIRMATION_MODE=owner_check to override YAML, got %q", overridden.Execution().WorkflowGuidance.ConfirmationMode)
	}
	if overridden.Execution().WorkflowGuidance.ReviewLessonReminderInterval != 6 {
		t.Fatalf("expected env override interval=6, got %d", overridden.Execution().WorkflowGuidance.ReviewLessonReminderInterval)
	}

	// Unknown confirmation_mode values (including removed model_check) must fail closed via env.
	for _, badMode := range []string{"model_check", "invalid"} {
		t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_CONFIRMATION_MODE", badMode)
		if _, err := Load(cfgPath); err == nil {
			t.Fatalf("expected invalid confirmation_mode %q to fail validation", badMode)
		}
	}
	// Explicit empty or whitespace-only YAML confirmation_mode must also fail closed.
	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_CONFIRMATION_MODE", "")
	for i, badYAMLMode := range []string{`""`, `"   "`} {
		rawBadMode := raw + "    confirmation_mode: " + badYAMLMode + "\n"
		badModePath := filepath.Join(dir, "config-bad-mode-"+string(rune('0'+i))+".yaml")
		if err := os.WriteFile(badModePath, []byte(rawBadMode), 0o600); err != nil {
			t.Fatalf("write bad confirmation_mode config (%s): %v", badYAMLMode, err)
		}
		if _, err := Load(badModePath); err == nil {
			t.Fatalf("expected YAML confirmation_mode %s to fail validation", badYAMLMode)
		}
	}

	t.Setenv("WORKSPACE_MCP_WORKFLOW_GUIDANCE_CONFIRMATION_MODE", "auto_run")
	overriddenAuto, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load(env auto_run) failed: %v", err)
	}
	if overriddenAuto.Execution().WorkflowGuidance.ConfirmationMode != "auto_run" {
		t.Fatalf("expected env confirmation_mode=auto_run, got %q", overriddenAuto.Execution().WorkflowGuidance.ConfirmationMode)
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

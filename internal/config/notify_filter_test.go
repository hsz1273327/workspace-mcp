package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNotificationFilterDefaultsAndExistingConfigCompat(t *testing.T) {
	def := Default()
	wantKinds := []string{"review", "subagent", "clone", "git", "devcontainer"}
	if !reflect.DeepEqual(def.Notifications.AlwaysNotifyKinds, wantKinds) {
		t.Fatalf("default always_notify_kinds = %v, want %v", def.Notifications.AlwaysNotifyKinds, wantKinds)
	}
	if def.Notifications.MinBGDuration.Duration != 30*time.Second {
		t.Fatalf("default min_bg_duration = %v, want 30s", def.Notifications.MinBGDuration.Duration)
	}

	// Existing config without new filter fields keeps non-breaking defaults.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `
server:
  listen_addr: "127.0.0.1:8080"
auth:
  local_dev_bypass: true
workspace:
  root: "` + dir + `"
notifications:
  email:
    enabled: true
    smtp_host: "smtp.example.com"
    smtp_port: 587
    from: "bot@example.com"
    to:
      - "user@example.com"
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("Load legacy config: %v", err)
	}
	if !reflect.DeepEqual(cfg.Notifications.AlwaysNotifyKinds, wantKinds) {
		t.Fatalf("legacy config always_notify_kinds = %v, want %v", cfg.Notifications.AlwaysNotifyKinds, wantKinds)
	}
	if cfg.Notifications.MinBGDuration.Duration != 30*time.Second {
		t.Fatalf("legacy config min_bg_duration = %v, want 30s", cfg.Notifications.MinBGDuration.Duration)
	}
}

func TestNotificationFilterExplicitYAMLOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `
server:
  listen_addr: "127.0.0.1:8080"
auth:
  local_dev_bypass: true
workspace:
  root: "` + dir + `"
notifications:
  always_notify_kinds: []
  min_bg_duration: "0s"
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("Load explicit override config: %v", err)
	}
	if len(cfg.Notifications.AlwaysNotifyKinds) != 0 {
		t.Fatalf("expected empty always_notify_kinds, got %v", cfg.Notifications.AlwaysNotifyKinds)
	}
	if cfg.Notifications.MinBGDuration.Duration != 0 {
		t.Fatalf("expected min_bg_duration=0s, got %v", cfg.Notifications.MinBGDuration.Duration)
	}
}

func TestValidateNotificationFilter(t *testing.T) {
	valid := Default()
	valid.Notifications.AlwaysNotifyKinds = []string{" REVIEW ", " Subagent ", "shell"}
	valid.Notifications.MinBGDuration = Duration{Duration: 0}
	if err := validateNotificationFilter(valid.Notifications); err != nil {
		t.Fatalf("expected valid filter config, got %v", err)
	}

	neg := Default()
	neg.Notifications.MinBGDuration = Duration{Duration: -1 * time.Second}
	if err := validateNotificationFilter(neg.Notifications); err == nil || !strings.Contains(err.Error(), "min_bg_duration") {
		t.Fatalf("expected negative min_bg_duration error, got %v", err)
	}

	badKind := Default()
	badKind.Notifications.AlwaysNotifyKinds = []string{"review", "unknown_kind"}
	if err := validateNotificationFilter(badKind.Notifications); err == nil || !strings.Contains(err.Error(), "always_notify_kinds") {
		t.Fatalf("expected invalid always_notify_kinds error, got %v", err)
	}
}

func TestNotificationFilterEnvOverrides(t *testing.T) {
	t.Setenv("WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS", "review,subagent,git")
	t.Setenv("WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION", "45s")

	cfg := Default()
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatalf("applyEnvOverrides: %v", err)
	}
	want := []string{"review", "subagent", "git"}
	if !reflect.DeepEqual(cfg.Notifications.AlwaysNotifyKinds, want) {
		t.Fatalf("env always_notify_kinds = %v, want %v", cfg.Notifications.AlwaysNotifyKinds, want)
	}
	if cfg.Notifications.MinBGDuration.Duration != 45*time.Second {
		t.Fatalf("env min_bg_duration = %v, want 45s", cfg.Notifications.MinBGDuration.Duration)
	}

	// "none" sentinel clears default always_notify_kinds.
	t.Setenv("WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS", "none")
	t.Setenv("WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION", "0s")
	cfg2 := Default()
	if err := applyEnvOverrides(cfg2); err != nil {
		t.Fatalf("applyEnvOverrides(none): %v", err)
	}
	if len(cfg2.Notifications.AlwaysNotifyKinds) != 0 {
		t.Fatalf("expected empty always_notify_kinds for none, got %v", cfg2.Notifications.AlwaysNotifyKinds)
	}
	if cfg2.Notifications.MinBGDuration.Duration != 0 {
		t.Fatalf("expected 0s min_bg_duration, got %v", cfg2.Notifications.MinBGDuration.Duration)
	}

	// Invalid duration fails closed.
	t.Setenv("WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION", "not-a-duration")
	if err := applyEnvOverrides(Default()); err == nil {
		t.Fatal("expected error for invalid WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION")
	}
}

func TestNotificationFilterEnvOverridesFailClosedViaLoad(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `
server:
  listen_addr: "127.0.0.1:8080"
auth:
  local_dev_bypass: true
workspace:
  root: "` + dir + `"
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("invalid kind via env fails Load", func(t *testing.T) {
		t.Setenv("WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS", "review,bogus")
		if _, err := loadConfigForTest(cfgPath); err == nil || !strings.Contains(err.Error(), "always_notify_kinds") {
			t.Fatalf("expected Load to reject invalid WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS, got %v", err)
		}
	})

	t.Run("negative duration via env fails Load", func(t *testing.T) {
		t.Setenv("WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION", "-5s")
		if _, err := loadConfigForTest(cfgPath); err == nil || !strings.Contains(err.Error(), "min_bg_duration") {
			t.Fatalf("expected Load to reject negative WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION, got %v", err)
		}
	})
}

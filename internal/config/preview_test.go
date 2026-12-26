package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreviewConfigDefaultsAndDisabled(t *testing.T) {
	cfg := Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid default config with preview disabled, got: %v", err)
	}
	if cfg.Preview.RedisURL != "" {
		t.Fatalf("expected preview.redis_url empty by default, got %q", cfg.Preview.RedisURL)
	}
	if cfg.Preview.DefaultTTL.Duration != 30*time.Minute {
		t.Fatalf("expected default_ttl 30m, got %v", cfg.Preview.DefaultTTL.Duration)
	}
	if cfg.Preview.MaxTTL.Duration != 2*time.Hour {
		t.Fatalf("expected max_ttl 2h, got %v", cfg.Preview.MaxTTL.Duration)
	}
	if cfg.Preview.MaxFileBytes != 50*1024*1024 {
		t.Fatalf("expected max_file_bytes 50MiB, got %d", cfg.Preview.MaxFileBytes)
	}
}

func TestPreviewConfigValidation(t *testing.T) {
	baseCfg := func() *Config {
		cfg := Default()
		cfg.Workspace.Root = t.TempDir()
		cfg.Auth.LocalDevBypass = true
		cfg.Preview.RedisURL = "redis://valkey:6379/0"
		cfg.Preview.PublicURL = "https://mcp.example.com"
		return cfg
	}

	if err := baseCfg().Validate(); err != nil {
		t.Fatalf("expected valid preview config, got: %v", err)
	}

	// Falls back to auth.oauth.public_url when preview.public_url is empty.
	cfgFallback := baseCfg()
	cfgFallback.Preview.PublicURL = ""
	cfgFallback.Auth.OAuth.PublicURL = "https://oauth.example.com"
	if err := cfgFallback.Validate(); err != nil {
		t.Fatalf("expected preview config falling back to oauth.public_url to be valid, got: %v", err)
	}

	// Missing both preview.public_url and auth.oauth.public_url -> error.
	cfgNoPublic := baseCfg()
	cfgNoPublic.Preview.PublicURL = ""
	cfgNoPublic.Auth.OAuth.PublicURL = ""
	if err := cfgNoPublic.Validate(); err == nil || !strings.Contains(err.Error(), "public_url") {
		t.Fatalf("expected missing public_url error, got: %v", err)
	}

	// Embedded password in redis_url -> rejected.
	cfgEmbeddedPass := baseCfg()
	cfgEmbeddedPass.Preview.RedisURL = "redis://:secret@valkey:6379/0"
	if err := cfgEmbeddedPass.Validate(); err == nil || !strings.Contains(err.Error(), "embedded password") {
		t.Fatalf("expected embedded password rejection, got: %v", err)
	}

	// Invalid scheme -> rejected.
	cfgBadScheme := baseCfg()
	cfgBadScheme.Preview.RedisURL = "http://valkey:6379/0"
	if err := cfgBadScheme.Validate(); err == nil || !strings.Contains(err.Error(), "redis://") {
		t.Fatalf("expected invalid scheme error, got: %v", err)
	}

	// default_ttl > max_ttl -> rejected.
	cfgBadTTL := baseCfg()
	cfgBadTTL.Preview.DefaultTTL = Duration{Duration: 3 * time.Hour}
	cfgBadTTL.Preview.MaxTTL = Duration{Duration: 2 * time.Hour}
	if err := cfgBadTTL.Validate(); err == nil || !strings.Contains(err.Error(), "default_ttl") {
		t.Fatalf("expected default_ttl > max_ttl error, got: %v", err)
	}
}

func TestPreviewConfigLoadYAMLAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
server:
  listen_addr: "127.0.0.1:8080"
auth:
  local_dev_bypass: true
workspace:
  root: "` + filepath.ToSlash(dir) + `"
preview:
  redis_url: "redis://valkey:6379/1"
  redis_password_env: "WORKSPACE_MCP_PREVIEW_REDIS_PASSWORD"
  key_prefix: "custom:preview:"
  public_url: "https://mcp.example.com"
  default_ttl: "15m"
  max_ttl: "1h"
  max_file_bytes: 10485760
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("WORKSPACE_MCP_PREVIEW_KEY_PREFIX", "env:preview:")
	cfg, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Preview.RedisURL != "redis://valkey:6379/1" {
		t.Fatalf("unexpected redis_url: %q", cfg.Preview.RedisURL)
	}
	if cfg.Preview.KeyPrefix != "env:preview:" {
		t.Fatalf("expected env override key_prefix, got %q", cfg.Preview.KeyPrefix)
	}
	if cfg.Preview.DefaultTTL.Duration != 15*time.Minute {
		t.Fatalf("expected 15m default_ttl, got %v", cfg.Preview.DefaultTTL.Duration)
	}
	if cfg.Preview.MaxFileBytes != 10485760 {
		t.Fatalf("expected 10485760 max_file_bytes, got %d", cfg.Preview.MaxFileBytes)
	}
}

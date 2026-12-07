package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadExampleYAMLWithEnvOverrides(t *testing.T) {
	t.Setenv("WORKSPACE_MCP_CF_TEAM_DOMAIN", "https://example.cloudflareaccess.com")
	t.Setenv("WORKSPACE_MCP_CF_AUDIENCE", "test-aud-tag")

	examplePath := filepath.Join("..", "..", "config.example.yaml")
	cfg, err := Load(examplePath)
	if err != nil {
		t.Fatalf("Load(config.example.yaml) failed: %v", err)
	}

	if cfg.Server.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("unexpected listen_addr: %q", cfg.Server.ListenAddr)
	}
	if cfg.Workspace.Root != "/workspaces" {
		t.Errorf("unexpected workspace.root: %q", cfg.Workspace.Root)
	}
	if cfg.Runtime.DevContainerIdleTTL.Duration != 2*time.Hour {
		t.Errorf("unexpected default devcontainer_idle_ttl: %v", cfg.Runtime.DevContainerIdleTTL.Duration)
	}
	if cfg.Execution.DefaultSyncTimeout.Duration != 30*time.Second {
		t.Errorf("unexpected default_sync_timeout: %v", cfg.Execution.DefaultSyncTimeout.Duration)
	}
	if cfg.Execution.MaxBGTasks != 8 {
		t.Errorf("unexpected max_bg_tasks: %d", cfg.Execution.MaxBGTasks)
	}
	if len(cfg.Execution.RedactEnvKeys) != 5 {
		t.Errorf("expected 5 redact_env_keys, got %d (%v)", len(cfg.Execution.RedactEnvKeys), cfg.Execution.RedactEnvKeys)
	}
	if cfg.Execution.ControlCLI.PolicyMode != "allowlist" {
		t.Errorf("unexpected default control_cli.policy_mode: %q", cfg.Execution.ControlCLI.PolicyMode)
	}
	if len(cfg.Execution.ControlCLI.AllowedCLIs) != 3 {
		t.Errorf("expected 3 default allowed_clis, got %v", cfg.Execution.ControlCLI.AllowedCLIs)
	}
	if cfg.Notifications.Email.SubjectPrefix != "[workspace-mcp]" {
		t.Errorf("unexpected default subject_prefix: %q", cfg.Notifications.Email.SubjectPrefix)
	}
}

func TestValidateSecurityInvariants(t *testing.T) {
	t.Run("production mode requires cloudflare access params", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected validation error when cloudflare access is missing in production mode")
		}
	})

	t.Run("local dev bypass permitted on loopback", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		cfg.Server.ListenAddr = "127.0.0.1:9090"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected loopback local_dev_bypass to succeed, got: %v", err)
		}
	})

	t.Run("local dev bypass rejected on non-loopback address", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		cfg.Server.ListenAddr = "0.0.0.0:8080"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected validation error when local_dev_bypass is enabled on 0.0.0.0")
		}
	})

	t.Run("invalid runtime mode rejected", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		cfg.Runtime.DefaultMode = "docker-in-docker"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected validation error for unknown runtime mode")
		}
	})

	t.Run("control_cli validates policy_mode and bare binary names", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true

		cfg.Execution.ControlCLI.PolicyMode = "invalid-mode"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected invalid control_cli.policy_mode to be rejected")
		}

		cfg.Execution.ControlCLI.PolicyMode = "denylist"
		cfg.Execution.ControlCLI.AllowedCLIs = []string{"/usr/bin/git"}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected path-qualified allowed_clis entry to be rejected")
		}

		cfg.Execution.ControlCLI.AllowedCLIs = []string{"gh", "tea", "git"}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid control_cli config to succeed, got: %v", err)
		}
	})

	t.Run("devcontainer idle ttl allows 0s or >=1h and rejects shorter positive durations", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true

		cfg.Runtime.DevContainerIdleTTL = Duration{Duration: 0}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected 0s (disabled) to be valid, got: %v", err)
		}

		cfg.Runtime.DevContainerIdleTTL = Duration{Duration: 30 * time.Minute}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected devcontainer_idle_ttl < 1h to be rejected")
		}

		cfg.Runtime.DevContainerIdleTTL = Duration{Duration: time.Hour}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected 1h to be valid, got: %v", err)
		}
	})

	t.Run("email notification validation enforces fields and header hygiene", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		cfg.Notifications.Email.Enabled = true
		cfg.Notifications.Email.SMTPHost = "smtp.example.com"
		cfg.Notifications.Email.From = "bot@example.com"
		cfg.Notifications.Email.To = []string{"user@example.com"}
		cfg.Notifications.Email.SubjectPrefix = "[gemini-wakeup]"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid email notification config, got: %v", err)
		}

		cfg.Notifications.Email.SubjectPrefix = "[bad]\r\nBcc: evil@example.com"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected CRLF in subject_prefix to be rejected")
		}
	})
}

func TestLoadJSONConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{
		"server": {"listen_addr": "localhost:8081"},
		"auth": {"local_dev_bypass": true},
		"workspace": {"root": "/tmp/ws", "allowed_projects": ["alpha", "beta"]},
		"runtime": {"default_mode": "direct"}
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write json config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load(json) failed: %v", err)
	}
	if cfg.Server.ListenAddr != "localhost:8081" {
		t.Errorf("unexpected listen_addr: %q", cfg.Server.ListenAddr)
	}
	if len(cfg.Workspace.AllowedProjects) != 2 {
		t.Errorf("expected 2 allowed projects, got %v", cfg.Workspace.AllowedProjects)
	}
}

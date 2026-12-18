package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssetsOutboxDefaultsAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	inboxDir := filepath.Join(dir, "inbox")
	outboxDir := filepath.Join(dir, "outbox")
	t.Setenv("WORKSPACE_MCP_ASSETS_INBOX_DIR", inboxDir)
	t.Setenv("WORKSPACE_MCP_ASSETS_OUTBOX_DIR", outboxDir)
	t.Setenv("WORKSPACE_MCP_ASSETS_MAX_EXPORT_BYTES", "12345678")
	t.Setenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_URL", "http://rclone-sync:5572/sync/copy")
	t.Setenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_STATUS_URL", "http://rclone-sync:5572/job/status")
	t.Setenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_PAYLOAD", "{\"srcFs\":\"/assets-outbox\",\"dstFs\":\"gdrive:outbox\",\"_async\":true}")
	t.Setenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_USER", "rclone")
	t.Setenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_PASSWORD_ENV", "RCLONE_PASS")
	t.Setenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_TIMEOUT", "45s")
	t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", filepath.Join(dir, "workspaces"))
	t.Setenv("WORKSPACE_MCP_LOCAL_DEV_BYPASS", "true")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if cfg.Assets.OutboxDir != outboxDir {
		t.Fatalf("OutboxDir = %q, want %q", cfg.Assets.OutboxDir, outboxDir)
	}
	if cfg.Assets.MaxExportBytes != 12345678 {
		t.Fatalf("MaxExportBytes = %d, want 12345678", cfg.Assets.MaxExportBytes)
	}
	if cfg.Assets.OutboxSyncURL != "http://rclone-sync:5572/sync/copy" {
		t.Fatalf("OutboxSyncURL = %q", cfg.Assets.OutboxSyncURL)
	}
	if cfg.Assets.OutboxSyncStatusURL != "http://rclone-sync:5572/job/status" {
		t.Fatalf("OutboxSyncStatusURL = %q", cfg.Assets.OutboxSyncStatusURL)
	}
	if cfg.Assets.OutboxSyncTimeout.Duration != 45*time.Second {
		t.Fatalf("OutboxSyncTimeout = %v, want 45s", cfg.Assets.OutboxSyncTimeout.Duration)
	}
}

func TestAssetsMaxExportBytesNonPositiveEnvRejected(t *testing.T) {
	for _, raw := range []string{"0", "-1024"} {
		t.Run("raw="+raw, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", dir)
			t.Setenv("WORKSPACE_MCP_LOCAL_DEV_BYPASS", "true")
			t.Setenv("WORKSPACE_MCP_ASSETS_MAX_EXPORT_BYTES", raw)

			if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "assets.max_export_bytes") {
				t.Fatalf("expected validation error for WORKSPACE_MCP_ASSETS_MAX_EXPORT_BYTES=%q, got %v", raw, err)
			}
		})
	}
}

func TestAssetsOutboxValidationErrors(t *testing.T) {
	baseCfg := func() *Config {
		c := Default()
		c.Auth.LocalDevBypass = true
		c.Workspace.Root = t.TempDir()
		return c
	}

	t.Run("same inbox and outbox dir rejected", func(t *testing.T) {
		c := baseCfg()
		shared := filepath.Join(t.TempDir(), "shared")
		c.Assets.InboxDir = shared
		c.Assets.OutboxDir = shared
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must be distinct") {
			t.Fatalf("expected distinct dir error, got %v", err)
		}
	})

	t.Run("outbox_sync_url without outbox_dir rejected", func(t *testing.T) {
		c := baseCfg()
		c.Assets.OutboxSyncURL = "http://rclone-sync:5572/sync/copy"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "assets.outbox_dir") {
			t.Fatalf("expected outbox_dir required error, got %v", err)
		}
	})

	t.Run("outbox_sync_url with embedded creds rejected", func(t *testing.T) {
		c := baseCfg()
		c.Assets.OutboxDir = filepath.Join(t.TempDir(), "outbox")
		c.Assets.OutboxSyncURL = "http://user:pass@rclone-sync:5572/sync/copy"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "embedded credentials") {
			t.Fatalf("expected embedded credentials error, got %v", err)
		}
	})

	t.Run("invalid outbox_sync_payload JSON rejected", func(t *testing.T) {
		c := baseCfg()
		c.Assets.OutboxDir = filepath.Join(t.TempDir(), "outbox")
		c.Assets.OutboxSyncURL = "http://rclone-sync:5572/sync/copy"
		c.Assets.OutboxSyncPayload = "{not-json"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "valid JSON") {
			t.Fatalf("expected valid JSON error, got %v", err)
		}
	})

	t.Run("outbox auth mutual exclusion rejected", func(t *testing.T) {
		c := baseCfg()
		c.Assets.OutboxDir = filepath.Join(t.TempDir(), "outbox")
		c.Assets.OutboxSyncURL = "http://rclone-sync:5572/sync/copy"
		c.Assets.OutboxSyncBasicAuthUser = "u"
		c.Assets.OutboxSyncBasicAuthPassEnv = "P"
		c.Assets.OutboxSyncBearerTokenEnv = "T"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cannot both be set") {
			t.Fatalf("expected mutually exclusive auth error, got %v", err)
		}
	})

	t.Run("reviewer client with allow_shared_space_write rejected", func(t *testing.T) {
		c := baseCfg()
		c.Auth.LocalDevBypass = false
		c.Auth.Mode = "oauth"
		c.Auth.OAuth.Provider = "builtin"
		c.Auth.OAuth.PublicURL = "https://mcp.example.com"
		c.Auth.OAuth.Builtin.AdminPasswordEnv = "ADMIN_PASS"
		c.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
		c.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
			"ro-bot": {
				Role:                  "reviewer",
				AllowSharedSpaceWrite: true,
			},
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "allow_shared_space_write") {
			t.Fatalf("expected readonly+allow_shared_space_write error, got %v", err)
		}
	})

	t.Run("developer client with allow_shared_space_write and shared_assets accepted", func(t *testing.T) {
		dir := t.TempDir()
		cfgFile := filepath.Join(dir, "config.yaml")
		yamlBody := strings.Join([]string{
			"server:",
			"  allowed_hosts:",
			"    - mcp.example.com",
			"auth:",
			"  mode: oauth",
			"  oauth:",
			"    provider: builtin",
			"    public_url: https://mcp.example.com",
			"    builtin:",
			"      admin_password_env: ADMIN_PASS",
			"      allowed_redirect_uris:",
			"        - https://client.example.com/cb",
			"      clients:",
			"        writer-bot:",
			"          role: developer",
			"          allow_shared_space_write: true",
			"          denied_tools:",
			"            - devcontainer_control",
			"workspace:",
			"  root: " + filepath.Join(dir, "workspaces"),
			"assets:",
			"  inbox_dir: " + filepath.Join(dir, "inbox"),
			"  outbox_dir: " + filepath.Join(dir, "outbox"),
		}, "\n")
		if err := os.WriteFile(cfgFile, []byte(yamlBody), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
		loaded, err := Load(cfgFile)
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if !loaded.Auth.OAuth.Builtin.Clients["writer-bot"].AllowSharedSpaceWrite {
			t.Fatal("expected AllowSharedSpaceWrite=true")
		}
	})
}

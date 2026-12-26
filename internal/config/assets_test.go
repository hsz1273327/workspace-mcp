package config

import (
	"testing"
	"time"
)

func TestAssetsConfigDefaultsValidationAndEnvOverrides(t *testing.T) {
	cfg := Default()
	if cfg.Sideload.Assets.MaxImportBytes != 50*1024*1024 {
		t.Fatalf("expected default MaxImportBytes 50 MiB, got %d", cfg.Sideload.Assets.MaxImportBytes)
	}
	if cfg.Sideload.Assets.SyncTimeout.Duration != 30*time.Second {
		t.Fatalf("expected default SyncTimeout 30s, got %v", cfg.Sideload.Assets.SyncTimeout.Duration)
	}

	cfg.Workspace.Root = "/workspaces"
	cfg.Auth.LocalDevBypass = true

	// SyncURL without InboxDir must fail
	cfg.Sideload.Assets.SyncURL = "http://rclone-sync:5572/sync/copy"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected sync_url without inbox_dir to be rejected")
	}

	// Valid inbox + sync config with basic auth env
	cfg.Sideload.Assets.InboxDir = "/assets-inbox"
	cfg.Sideload.Assets.SyncPayload = `{"srcFs":"gdrive:inbox","dstFs":"/assets-inbox"}`
	cfg.Sideload.Assets.SyncBasicAuthUser = "syncbot"
	cfg.Sideload.Assets.SyncBasicAuthPassEnv = "WORKSPACE_MCP_ASSETS_SYNC_PASSWORD"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid assets config to succeed, got: %v", err)
	}

	// Invalid JSON payload must fail
	cfg.Sideload.Assets.SyncPayload = `{not-json}`
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid JSON sync_payload to be rejected")
	}
	cfg.Sideload.Assets.SyncPayload = ""

	// Mutual exclusion of basic auth and bearer token
	cfg.Sideload.Assets.SyncBearerTokenEnv = "SYNC_TOKEN"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected both basic auth and bearer token env to be rejected")
	}
	cfg.Sideload.Assets.SyncBearerTokenEnv = ""

	// Basic auth without password env must fail
	cfg.Sideload.Assets.SyncBasicAuthPassEnv = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected basic auth user without password_env to be rejected")
	}
	cfg.Sideload.Assets.SyncBasicAuthUser = ""

	// SyncTimeout > 2m must fail
	cfg.Sideload.Assets.SyncTimeout = Duration{Duration: 3 * time.Minute}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected sync_timeout > 2m to be rejected")
	}
	cfg.Sideload.Assets.SyncTimeout = Duration{Duration: 30 * time.Second}

	// Invalid scheme in sync_url must fail
	cfg.Sideload.Assets.SyncURL = "file:///etc/passwd"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected non-http(s) sync_url to be rejected")
	}

	// Embedded userinfo credentials in sync_url must fail
	for _, badURL := range []string{
		"http://user:pass@rclone-sync:5572/sync/copy",
		"https://user@rclone-sync:5572/sync/copy",
	} {
		cfg.Sideload.Assets.SyncURL = badURL
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected sync_url with embedded userinfo %q to be rejected", badURL)
		}
	}

	// Env overrides
	t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", "/workspaces")
	t.Setenv("WORKSPACE_MCP_LOCAL_DEV_BYPASS", "true")
	t.Setenv("WORKSPACE_MCP_ASSETS_INBOX_DIR", "/assets-inbox")
	t.Setenv("WORKSPACE_MCP_ASSETS_MAX_IMPORT_BYTES", "10485760")
	t.Setenv("WORKSPACE_MCP_ASSETS_SYNC_URL", "http://rclone-sync:5572/sync/copy")
	t.Setenv("WORKSPACE_MCP_ASSETS_SYNC_PAYLOAD", `{"srcFs":"gdrive:inbox","dstFs":"/assets-inbox"}`)
	t.Setenv("WORKSPACE_MCP_ASSETS_SYNC_TIMEOUT", "45s")

	loaded, err := loadConfigForTest("")
	if err != nil {
		t.Fatalf("Load with assets env overrides failed: %v", err)
	}
	if loaded.Sideload.Assets.InboxDir != "/assets-inbox" || loaded.Sideload.Assets.MaxImportBytes != 10485760 || loaded.Sideload.Assets.SyncTimeout.Duration != 45*time.Second {
		t.Fatalf("unexpected loaded assets config: %+v", loaded.Sideload.Assets)
	}

	// sync_status_url without sync_url must fail
	savedSyncURL := cfg.Sideload.Assets.SyncURL
	cfg.Sideload.Assets.SyncURL = ""
	cfg.Sideload.Assets.SyncStatusURL = "http://rclone-sync:5572/job/status"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected sync_status_url without sync_url to be rejected")
	}
	cfg.Sideload.Assets.SyncURL = savedSyncURL

	// Valid explicit sync_status_url succeeds
	cfg.Sideload.Assets.SyncURL = "http://rclone-sync:5572/sync/copy"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid sync_status_url config to succeed, got: %v", err)
	}

	// Invalid scheme or embedded userinfo in sync_status_url must fail
	cfg.Sideload.Assets.SyncStatusURL = "file:///tmp/status"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected non-http(s) sync_status_url to be rejected")
	}
	cfg.Sideload.Assets.SyncStatusURL = "http://admin:secret@rclone-sync:5572/job/status"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected sync_status_url with embedded credentials to be rejected")
	}
	cfg.Sideload.Assets.SyncStatusURL = ""

	// Env override for WORKSPACE_MCP_ASSETS_SYNC_STATUS_URL
	t.Setenv("WORKSPACE_MCP_ASSETS_SYNC_STATUS_URL", "http://rclone-sync:5572/job/status")
	loaded2, err := loadConfigForTest("")
	if err != nil {
		t.Fatalf("Load with sync_status_url env override failed: %v", err)
	}
	if loaded2.Sideload.Assets.SyncStatusURL != "http://rclone-sync:5572/job/status" {
		t.Fatalf("unexpected loaded sync_status_url: %q", loaded2.Sideload.Assets.SyncStatusURL)
	}
}

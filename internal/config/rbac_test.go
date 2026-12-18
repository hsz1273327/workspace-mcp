package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinOAuthClientRBACLoadYAMLAndValidate(t *testing.T) {
	yamlContent := `
server:
  listen_addr: "127.0.0.1:8080"
auth:
  local_dev_bypass: false
  mode: "oauth"
  oauth:
    provider: "builtin"
    public_url: "https://mcp.example.com"
    builtin:
      admin_password_env: "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD"
      clients:
        gemini-dev:
          client_secret_env: "GEMINI_SECRET"
          allowed_redirect_uris:
            - "https://gemini.google.com/callback"
          role: "developer"
          denied_tools:
            - "devcontainer_control"
        chatgpt-reviewer:
          allowed_redirect_uris:
            - "https://chatgpt.com/connector_platform_oauth_redirect"
          role: "reviewer"
          allowed_projects:
            - "github.com/org/repo-a"
        cli-custom:
          allowed_redirect_uris:
            - "http://127.0.0.1:8976/callback"
          allowed_tools:
            - "list_workspaces"
            - "read_file"
          allowed_projects:
            - "github.com/org"
workspace:
  root: "/tmp/workspaces"
`
	cfgPath := filepath.Join(t.TempDir(), "rbac.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load rbac.yaml failed: %v", err)
	}

	if got := cfg.Auth.OAuth.Builtin.Clients["gemini-dev"].Role; got != "developer" {
		t.Errorf("expected gemini-dev role=developer, got %q", got)
	}
	if got := cfg.Auth.OAuth.Builtin.Clients["chatgpt-reviewer"].AllowedProjects; len(got) != 1 || got[0] != "github.com/org/repo-a" {
		t.Errorf("unexpected chatgpt-reviewer allowed_projects: %+v", got)
	}
	if got := cfg.Auth.OAuth.Builtin.Clients["cli-custom"].AllowedTools; len(got) != 2 || got[0] != "list_workspaces" || got[1] != "read_file" {
		t.Errorf("unexpected cli-custom allowed_tools: %+v", got)
	}
}

func TestBuiltinOAuthClientRBACValidationErrors(t *testing.T) {
	base := func(client BuiltinOAuthClientConfig) *Config {
		cfg := Default()
		cfg.Auth.LocalDevBypass = false
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "builtin"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD"
		client.AllowedRedirectURIs = []string{"https://gemini.google.com/callback"}
		cfg.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
			"client-a": client,
		}
		return cfg
	}

	cases := []struct {
		name   string
		client BuiltinOAuthClientConfig
	}{
		{
			name:   "invalid role",
			client: BuiltinOAuthClientConfig{Role: "root"},
		},
		{
			name:   "role and allowed_tools both set",
			client: BuiltinOAuthClientConfig{Role: "reviewer", AllowedTools: []string{"read_file"}},
		},
		{
			name:   "unknown allowed_tools",
			client: BuiltinOAuthClientConfig{AllowedTools: []string{"nonexistent_tool"}},
		},
		{
			name:   "unknown denied_tools",
			client: BuiltinOAuthClientConfig{DeniedTools: []string{"nonexistent_tool"}},
		},
		{
			name:   "invalid allowed_projects segment count",
			client: BuiltinOAuthClientConfig{AllowedProjects: []string{"github.com/org/repo/subdir"}},
		},
		{
			name:   "invalid allowed_projects dotdot",
			client: BuiltinOAuthClientConfig{AllowedProjects: []string{"github.com/../repo"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := base(tc.client).Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestAllowedToolsSharedSpaceWriteRequiresExplicitFlag(t *testing.T) {
	makeCfg := func(clients map[string]BuiltinOAuthClientConfig) *Config {
		cfg := Default()
		cfg.Workspace.Root = t.TempDir()
		cfg.Auth.LocalDevBypass = false
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "builtin"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://gemini.google.com/callback"}
		cfg.Auth.OAuth.Builtin.Clients = clients
		return cfg
	}
	// Legacy removed tool names must be rejected in allowed_tools.
	for _, removed := range []string{"list_inbox", "import_asset", "export_asset", "sync_inbox", "sync_outbox", "poll_bg", "wait_bg", "kill_bg", "list_bg", "read_image", "read_audio"} {
		cfg := makeCfg(map[string]BuiltinOAuthClientConfig{
			"client-a": {AllowedTools: []string{removed}},
		})
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "unknown") {
			t.Fatalf("expected removed tool %q to be rejected, got %v", removed, err)
		}
	}
	// shared_assets in allowed_tools without allow_shared_space_write is read-only (can coexist with developer).
	cfgRO := makeCfg(map[string]BuiltinOAuthClientConfig{
		"dev-1":  {Role: "developer"},
		"ro-bot": {AllowedTools: []string{"shared_assets", "bg_task", "read_media"}},
	})
	if err := cfgRO.Validate(); err != nil {
		t.Fatalf("expected developer + read-only shared_assets/bg_task/read_media client to be accepted, got %v", err)
	}
	// shared_assets with allow_shared_space_write=true counts as write-capable (cannot coexist with developer).
	cfgConflict := makeCfg(map[string]BuiltinOAuthClientConfig{
		"dev-1":    {Role: "developer"},
		"exporter": {AllowedTools: []string{"shared_assets"}, AllowSharedSpaceWrite: true},
	})
	if err := cfgConflict.Validate(); err == nil {
		t.Fatal("expected single-writer conflict between developer and allow_shared_space_write client")
	}
}

func TestBuiltinOAuthSingleWriteClientValidation(t *testing.T) {
	makeCfg := func(clients map[string]BuiltinOAuthClientConfig) *Config {
		cfg := Default()
		cfg.Workspace.Root = t.TempDir()
		cfg.Auth.LocalDevBypass = false
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "builtin"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
		cfg.Auth.OAuth.Builtin.Clients = clients
		return cfg
	}

	// 0 write clients (all reviewers): valid
	if err := makeCfg(map[string]BuiltinOAuthClientConfig{
		"rev-1": {Role: "reviewer"},
		"rev-2": {Role: "reviewer"},
	}).Validate(); err != nil {
		t.Fatalf("expected all-reviewer config valid, got %v", err)
	}

	// 1 developer + 2 reviewers + 1 read-only allowed_tools: valid
	if err := makeCfg(map[string]BuiltinOAuthClientConfig{
		"dev-main":  {Role: "developer"},
		"rev-1":     {Role: "reviewer"},
		"rev-2":     {Role: "reviewer"},
		"custom-ro": {AllowedTools: []string{"list_workspaces", "read_file"}},
	}).Validate(); err != nil {
		t.Fatalf("expected single-developer + reviewers valid, got %v", err)
	}

	// 2 developers: rejected
	if err := makeCfg(map[string]BuiltinOAuthClientConfig{
		"dev-1": {Role: "developer"},
		"dev-2": {Role: "developer"},
	}).Validate(); err == nil {
		t.Fatal("expected 2 developers to be rejected")
	}

	// 1 developer + 1 write-capable allowed_tools: rejected
	if err := makeCfg(map[string]BuiltinOAuthClientConfig{
		"dev-1":       {Role: "developer"},
		"custom-exec": {AllowedTools: []string{"read_file", "run_bash"}},
	}).Validate(); err == nil {
		t.Fatal("expected developer + write-capable allowed_tools to be rejected")
	}

	// removed roles admin / readonly rejected
	if err := makeCfg(map[string]BuiltinOAuthClientConfig{
		"old-admin": {Role: "admin"},
	}).Validate(); err == nil {
		t.Fatal("expected removed role admin to be rejected")
	}
	if err := makeCfg(map[string]BuiltinOAuthClientConfig{
		"old-ro": {Role: "readonly"},
	}).Validate(); err == nil {
		t.Fatal("expected removed role readonly to be rejected")
	}
}

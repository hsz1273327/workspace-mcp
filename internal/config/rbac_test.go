package config

import (
	"os"
	"path/filepath"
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
        gemini-admin:
          client_secret_env: "GEMINI_SECRET"
          allowed_redirect_uris:
            - "https://gemini.google.com/callback"
          role: "admin"
          denied_tools:
            - "clone_repo"
        chatgpt-readonly:
          allowed_redirect_uris:
            - "https://chatgpt.com/connector_platform_oauth_redirect"
          role: "readonly"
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

	if got := cfg.Auth.OAuth.Builtin.Clients["gemini-admin"].Role; got != "admin" {
		t.Errorf("expected gemini-admin role=admin, got %q", got)
	}
	if got := cfg.Auth.OAuth.Builtin.Clients["chatgpt-readonly"].AllowedProjects; len(got) != 1 || got[0] != "github.com/org/repo-a" {
		t.Errorf("unexpected chatgpt-readonly allowed_projects: %+v", got)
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
			client: BuiltinOAuthClientConfig{Role: "readonly", AllowedTools: []string{"read_file"}},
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

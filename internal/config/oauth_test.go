package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBuiltinOAuthConfigValidationAndEnvOverrides(t *testing.T) {
	t.Run("builtin oauth defaults and valid config", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{
			"https://gemini.google.com/callback",
			"http://127.0.0.1:8765/cb",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid builtin oauth config to succeed, got: %v", err)
		}
	})

	t.Run("builtin oauth rejects wildcards, fragments, userinfo, and non-loopback http redirects", func(t *testing.T) {
		for _, badRedirect := range []string{
			"https://gemini.google.com/*",
			"https://gemini.google.com/callback#frag",
			"https://user:pass@gemini.google.com/callback",
			"http://evil.example.com/callback",
			"javascript:alert(1)",
		} {
			cfg := Default()
			cfg.Workspace.Root = "/workspaces"
			cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
			cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{badRedirect}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected invalid redirect URI %q to be rejected", badRedirect)
			}
		}
	})

	t.Run("builtin oauth rejects raw secret assignments in *_env fields and bad TTLs", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://gemini.google.com/callback"}

		cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "MY_PASS=secret"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected env var name containing '=' to be rejected")
		}
		cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD"

		cfg.Auth.OAuth.Builtin.AccessTokenTTL = Duration{Duration: 48 * time.Hour}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected access_token_ttl > 24h to be rejected")
		}
		cfg.Auth.OAuth.Builtin.AccessTokenTTL = Duration{Duration: 2 * time.Hour}
		cfg.Auth.OAuth.Builtin.RefreshTokenTTL = Duration{Duration: time.Hour}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected refresh_token_ttl < access_token_ttl to be rejected")
		}
	})

	t.Run("external oauth validates opaque token settings", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.OAuth.Provider = "external"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Issuer = "https://accounts.google.com"
		cfg.Auth.OAuth.Audience = "client-id.apps.googleusercontent.com"
		cfg.Auth.OAuth.AllowedEmails = []string{"owner@example.com"}

		cfg.Auth.OAuth.OpaqueTokenMode = "invalid"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected invalid opaque_token_mode to be rejected")
		}
		cfg.Auth.OAuth.OpaqueTokenMode = "userinfo"

		cfg.Auth.OAuth.OpaqueCacheTTL = Duration{Duration: 10 * time.Minute}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected opaque_cache_ttl > 5m to be rejected")
		}
		cfg.Auth.OAuth.OpaqueCacheTTL = Duration{Duration: 60 * time.Second}

		cfg.Auth.OAuth.UserInfoURL = "http://openidconnect.googleapis.com/v1/userinfo"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected non-HTTPS userinfo_url to be rejected")
		}
		cfg.Auth.OAuth.UserInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
		cfg.Auth.OAuth.TokenInfoURL = "https://oauth2.googleapis.com/tokeninfo"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid external opaque oauth config, got: %v", err)
		}
	})

	t.Run("env overrides populate builtin oauth config without config file", func(t *testing.T) {
		t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", "/workspaces")
		t.Setenv("WORKSPACE_MCP_OAUTH_PUBLIC_URL", "https://mcp.example.com")
		t.Setenv("WORKSPACE_MCP_OAUTH_CLIENT_ID", "gemini-web")
		t.Setenv("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URIS", "https://gemini.google.com/cb1, https://gemini.google.com/cb2")
		t.Setenv("WORKSPACE_MCP_OAUTH_ACCESS_TOKEN_TTL", "30m")
		t.Setenv("WORKSPACE_MCP_OAUTH_REFRESH_TOKEN_TTL", "168h")
		t.Setenv("WORKSPACE_MCP_OAUTH_STATE_FILE", "/var/lib/workspace-mcp/oauth-state.json")

		cfg, err := loadConfigForTest("")
		if err != nil {
			t.Fatalf("Load builtin oauth from env failed: %v", err)
		}
		if cfg.Auth.Mode != "oauth" || cfg.Auth.OAuth.Provider != "builtin" {
			t.Fatalf("expected default oauth/builtin, got mode=%q provider=%q", cfg.Auth.Mode, cfg.Auth.OAuth.Provider)
		}
		if cfg.Auth.OAuth.Builtin.ClientID != "gemini-web" || len(cfg.Auth.OAuth.Builtin.AllowedRedirectURIs) != 2 {
			t.Fatalf("unexpected builtin oauth config: %+v", cfg.Auth.OAuth.Builtin)
		}
		if cfg.Auth.OAuth.Builtin.AccessTokenTTL.Duration != 30*time.Minute || cfg.Auth.OAuth.Builtin.RefreshTokenTTL.Duration != 168*time.Hour {
			t.Fatalf("unexpected builtin oauth TTLs: %+v", cfg.Auth.OAuth.Builtin)
		}
		if cfg.Auth.OAuth.Builtin.StateFile != "/var/lib/workspace-mcp/oauth-state.json" {
			t.Fatalf("unexpected state_file: %q", cfg.Auth.OAuth.Builtin.StateFile)
		}
	})

	t.Run("builtin oauth accepts allowed_redirect_uri_prefixes list and rejects unsafe prefixes", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{
			"https://oauth-redirect.googleusercontent.com/r/",
			"https://chatgpt.com/connector_platform_oauth_redirect/",
			"http://127.0.0.1:8765/cb/",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid builtin oauth prefixes to succeed, got: %v", err)
		}

		for _, badPrefix := range []string{
			"https://oauth-redirect.googleusercontent.com/",
			"https://oauth-redirect.googleusercontent.com/r",
			"https://oauth-redirect.googleusercontent.com/r/*",
			"https://oauth-redirect.googleusercontent.com/r/../x/",
			"https://oauth-redirect.googleusercontent.com/r/?foo=bar",
			"http://evil.example.com/r/",
		} {
			bad := Default()
			bad.Workspace.Root = "/workspaces"
			bad.Auth.OAuth.PublicURL = "https://mcp.example.com"
			bad.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{badPrefix}
			if err := bad.Validate(); err == nil {
				t.Fatalf("expected unsafe prefix %q to be rejected", badPrefix)
			}
		}
	})

	t.Run("env overrides populate allowed_redirect_uri_prefixes", func(t *testing.T) {
		t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", "/workspaces")
		t.Setenv("WORKSPACE_MCP_OAUTH_PUBLIC_URL", "https://mcp.example.com")
		t.Setenv("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URI_PREFIXES", "https://oauth-redirect.googleusercontent.com/r/, https://chatgpt.com/oauth/")

		cfg, err := loadConfigForTest("")
		if err != nil {
			t.Fatalf("Load builtin oauth with prefixes from env failed: %v", err)
		}
		if len(cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes) != 2 {
			t.Fatalf("unexpected allowed_redirect_uri_prefixes: %+v", cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes)
		}
	})

	t.Run("builtin oauth supports multiple clients map in YAML with per-client and inherited redirects", func(t *testing.T) {
		yamlContent := `
workspace:
  root: "/workspaces"
auth:
  local_dev_bypass: false
  mode: "oauth"
  oauth:
    provider: "builtin"
    public_url: "https://mcp.example.com"
    builtin:
      admin_password_env: "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD"
      allowed_redirect_uri_prefixes:
        - "https://fallback.example.com/cb/"
      clients:
        gemini-web:
          client_secret_env: "WORKSPACE_MCP_OAUTH_GEMINI_SECRET"
          allowed_redirect_uri_prefixes:
            - "https://oauth-redirect.googleusercontent.com/r/"
        chatgpt-web:
          client_secret_env: "WORKSPACE_MCP_OAUTH_CHATGPT_SECRET"
          role: "reviewer"
          allowed_redirect_uri_prefixes:
            - "https://chatgpt.com/connector_platform_oauth_redirect/"
        local-cli:
          client_secret_env: ""
          role: "reviewer"
`
		cfgPath := filepath.Join(t.TempDir(), "multi-client.yaml")
		if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
			t.Fatalf("write temp yaml: %v", err)
		}
		cfg, err := loadConfigForTest(cfgPath)
		if err != nil {
			t.Fatalf("Load multi-client yaml failed: %v", err)
		}
		if len(cfg.Auth.OAuth.Builtin.Clients) != 3 {
			t.Fatalf("expected 3 builtin clients, got %d", len(cfg.Auth.OAuth.Builtin.Clients))
		}
		if cfg.Auth.OAuth.Builtin.Clients["gemini-web"].ClientSecretEnv != "WORKSPACE_MCP_OAUTH_GEMINI_SECRET" {
			t.Fatalf("unexpected gemini-web client config: %+v", cfg.Auth.OAuth.Builtin.Clients["gemini-web"])
		}
		if len(cfg.Auth.OAuth.Builtin.Clients["chatgpt-web"].AllowedRedirectURIPrefixes) != 1 {
			t.Fatalf("unexpected chatgpt-web prefixes: %+v", cfg.Auth.OAuth.Builtin.Clients["chatgpt-web"])
		}
	})
}

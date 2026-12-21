package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadSubagentYAMLAndRBACSwitches(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `server:
  listen_addr: "127.0.0.1:8080"
auth:
  mode: "oauth"
  oauth:
    provider: "builtin"
    public_url: "https://mcp.example.com"
    builtin:
      admin_password_env: "ADMIN_PASS"
      allowed_redirect_uri_prefixes:
        - "https://oauth-redirect.googleusercontent.com/r/"
      clients:
        gemini-dev:
          role: "developer"
          allow_subagent_review: true
          allow_subagent_dispatch: true
        chatgpt-rev:
          role: "reviewer"
          allow_subagent_review: true
workspace:
  root: "/workspaces"
subagent:
  enabled: true
  backend: "pi"
  runtime: "docker"
  docker_image: "ghcr.io/example/pi-agent:latest"
  container:
    name_prefix: "ws-pi-custom"
  model: "claude-sonnet-4-5"
  llm_provider: "anthropic"
  review_model: "claude-opus-4-5"
  review_llm_provider: "anthropic"
  api_key_envs:
    - "ANTHROPIC_API_KEY"
  session_dir: "/var/lib/workspace-mcp/pi-sessions"
  review_enabled: true
  dispatch_enabled: true
  review_http:
    enabled: true
    path: "/v1/review"
    bearer_token_env: "WORKSPACE_MCP_REVIEW_API_TOKEN"
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if !cfg.Subagent.Enabled || cfg.Subagent.Backend != "pi" || cfg.Subagent.DockerImage != "ghcr.io/example/pi-agent:latest" ||
		cfg.Subagent.Container.NamePrefix != "ws-pi-custom" ||
		cfg.Subagent.LLMProvider != "anthropic" || cfg.Subagent.ReviewLLMProvider != "anthropic" {
		t.Fatalf("unexpected subagent config: %+v", cfg.Subagent)
	}
	if !cfg.Subagent.ReviewHTTP.Enabled || cfg.Subagent.ReviewHTTP.BearerTokenEnv != "WORKSPACE_MCP_REVIEW_API_TOKEN" {
		t.Fatalf("unexpected review_http config: %+v", cfg.Subagent.ReviewHTTP)
	}
	if !cfg.Auth.OAuth.Builtin.Clients["gemini-dev"].AllowSubagentDispatch || !cfg.Auth.OAuth.Builtin.Clients["chatgpt-rev"].AllowSubagentReview {
		t.Fatalf("expected subagent RBAC switches to parse cleanly")
	}

	t.Setenv("WORKSPACE_MCP_SUBAGENT_BACKEND", "pi")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_NAME_PREFIX", "ws-pi-env")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_LLM_PROVIDER", "openai")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_REVIEW_LLM_PROVIDER", "google")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_RUNTIME", "direct")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_BINARY", "/usr/local/bin/pi")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_API_KEY_ENVS", "ANTHROPIC_API_KEY,OPENROUTER_API_KEY")
	cfg2, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() with env overrides failed: %v", err)
	}
	if cfg2.Subagent.Backend != "pi" || cfg2.Subagent.Container.NamePrefix != "ws-pi-env" ||
		cfg2.Subagent.LLMProvider != "openai" || cfg2.Subagent.ReviewLLMProvider != "google" ||
		cfg2.Subagent.Runtime != "direct" || cfg2.Subagent.Binary != "/usr/local/bin/pi" || len(cfg2.Subagent.APIKeyEnvs) != 2 {
		t.Fatalf("env overrides did not apply: %+v", cfg2.Subagent)
	}
}

func TestValidateSubagentAndRBACSwitchErrors(t *testing.T) {
	base := func() *Config {
		c := Default()
		c.Auth.LocalDevBypass = true
		c.Workspace.Root = "/workspaces"
		return c
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name: "review_http enabled without subagent enabled",
			mutate: func(c *Config) {
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
			},
			wantErr: "subagent.enabled must be true",
		},
		{
			name: "docker runtime with invalid docker_binary",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "docker"
				c.Subagent.DockerImage = "img:latest"
				c.Subagent.DockerBinary = "-evil"
			},
			wantErr: "invalid subagent.docker_binary",
		},
		{
			name: "docker runtime with invalid binary",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "docker"
				c.Subagent.DockerImage = "img:latest"
				c.Subagent.Binary = "--inject"
			},
			wantErr: "invalid subagent.binary",
		},
		{
			name: "docker runtime without docker_image",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "docker"
			},
			wantErr: "docker_image is required",
		},
		{
			name: "unsupported backend",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Backend = "unknown"
				c.Subagent.DockerImage = "img:latest"
			},
			wantErr: "invalid subagent.backend",
		},
		{
			name: "invalid dispatch_exec_mode_prefer auto rejected",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.DispatchExecModePrefer = "auto"
			},
			wantErr: "invalid subagent.dispatch_exec_mode_prefer",
		},
		{
			name: "role writable_paths dotgit rejected",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.Roles = map[string]SubagentRoleConfig{
					"clerk": {WritablePaths: []string{".git/config"}},
				}
			},
			wantErr: "cannot target .git metadata",
		},
		{
			name: "role writable_paths traversal rejected",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.Roles = map[string]SubagentRoleConfig{
					"clerk": {WritablePaths: []string{"../escape/**"}},
				}
			},
			wantErr: "cannot contain '..' traversal",
		},
		{
			name: "review_http without bearer_token_env",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
			},
			wantErr: "bearer_token_env is required",
		},
		{
			name: "review_http path conflicts with mcp_path",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
				c.Subagent.ReviewHTTP.Path = "/mcp"
			},
			wantErr: "conflicts with reserved server endpoint",
		},
		{
			name: "review_http path conflicts with tasks_path",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
				c.Subagent.ReviewHTTP.Path = "/tasks"
			},
			wantErr: "conflicts with server.tasks_path",
		},
		{
			name: "review_http path conflicts with tasks_path subtree",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
				c.Subagent.ReviewHTTP.Path = "/tasks/api"
			},
			wantErr: "conflicts with server.tasks_path",
		},
		{
			name: "review_http path conflicts with preview prefix",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
				c.Subagent.ReviewHTTP.Path = "/preview/item"
			},
			wantErr: "conflicts with reserved /preview/ route prefix",
		},
		{
			name: "review_http path conflicts with icon route",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
				c.Subagent.ReviewHTTP.Path = "/favicon.ico"
			},
			wantErr: "conflicts with reserved server endpoint",
		},
		{
			name: "review_http path conflicts with oauth route",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
				c.Subagent.ReviewHTTP.Path = "/oauth/token"
			},
			wantErr: "conflicts with reserved server endpoint",
		},
		{
			name: "review_http path cannot be root",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewHTTP.Enabled = true
				c.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_TOK"
				c.Subagent.ReviewHTTP.Path = "/"
			},
			wantErr: "cannot be the root path",
		},
		{
			name: "all subagent surfaces disabled while enabled=true",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewEnabled = false
				c.Subagent.DispatchEnabled = false
				c.Subagent.ReviewHTTP.Enabled = false
			},
			wantErr: "requires at least one of review_enabled",
		},
		{
			name: "review_prompt and review_prompt_file mutually exclusive",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.ReviewPrompt = "custom"
				c.Subagent.ReviewPromptFile = "/etc/review.md"
			},
			wantErr: "mutually exclusive",
		},
		{
			name: "relative full_review_prompt_file",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.FullReviewPromptFile = "relative/prompt.md"
			},
			wantErr: "must be an absolute path",
		},
		{
			name: "relative session_dir",
			mutate: func(c *Config) {
				c.Subagent.Enabled = true
				c.Subagent.Runtime = "direct"
				c.Subagent.SessionDir = "relative/sessions"
			},
			wantErr: "must be an absolute path",
		},
		{
			name: "reviewer with allow_subagent_dispatch rejected",
			mutate: func(c *Config) {
				c.Auth.LocalDevBypass = false
				c.Auth.OAuth.PublicURL = "https://mcp.example.com"
				c.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://oauth-redirect.googleusercontent.com/r/"}
				c.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
					"rev": {
						Role:                  "reviewer",
						AllowSubagentDispatch: true,
					},
				}
			},
			wantErr: "allow_subagent_dispatch=true with role",
		},
		{
			name: "second writer via allow_subagent_dispatch rejected",
			mutate: func(c *Config) {
				c.Auth.LocalDevBypass = false
				c.Auth.OAuth.PublicURL = "https://mcp.example.com"
				c.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://oauth-redirect.googleusercontent.com/r/"}
				c.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
					"dev": {Role: "developer"},
					"c2": {
						AllowedTools:          []string{"read_file"},
						AllowSubagentDispatch: true,
					},
				}
			},
			wantErr: "at most one write-capable client",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestDefaultSubagentTimeouts(t *testing.T) {
	cfg := Default()
	if cfg.Subagent.DefaultTimeout.Duration != 30*time.Minute {
		t.Fatalf("expected default subagent timeout 30m, got %s", cfg.Subagent.DefaultTimeout.Duration)
	}
	if cfg.Subagent.MaxTimeout.Duration != time.Hour {
		t.Fatalf("expected max subagent timeout 1h, got %s", cfg.Subagent.MaxTimeout.Duration)
	}
	if cfg.Subagent.ReviewMaxDiffBytes != DefaultReviewMaxDiffBytes {
		t.Fatalf("expected default review_max_diff_bytes %d, got %d", DefaultReviewMaxDiffBytes, cfg.Subagent.ReviewMaxDiffBytes)
	}
}

func TestSubagentReviewMaxDiffBytesValidationAndEnv(t *testing.T) {
	cfg := Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = t.TempDir()
	cfg.Subagent.ReviewMaxDiffBytes = -1
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "review_max_diff_bytes") {
		t.Fatalf("expected negative review_max_diff_bytes error, got: %v", err)
	}
	cfg.Subagent.ReviewMaxDiffBytes = MaxReviewMaxDiffBytes + 1
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "review_max_diff_bytes") {
		t.Fatalf("expected oversized review_max_diff_bytes error, got: %v", err)
	}
	cfg.Subagent.ReviewMaxDiffBytes = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected 0 review_max_diff_bytes (use default) to validate, got: %v", err)
	}
	cfg.Subagent.ReviewMaxDiffBytes = 128 * 1024
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid review_max_diff_bytes to pass, got: %v", err)
	}

	t.Setenv("WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES", "32768")
	loaded := Default()
	if err := applyEnvOverrides(loaded); err != nil {
		t.Fatalf("applyEnvOverrides: %v", err)
	}
	if loaded.Subagent.ReviewMaxDiffBytes != 32768 {
		t.Fatalf("expected env override 32768, got %d", loaded.Subagent.ReviewMaxDiffBytes)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	t.Setenv("ADMIN_PASS", "testpass")
	if err := os.WriteFile(cfgPath, []byte(`server:
  listen_addr: "127.0.0.1:8080"
auth:
  mode: "oauth"
  oauth:
    provider: "builtin"
    public_url: "https://mcp.example.com"
    builtin:
      admin_password_env: "ADMIN_PASS"
      allowed_redirect_uri_prefixes:
        - "https://oauth-redirect.googleusercontent.com/r/"
      clients:
        gemini-dev:
          role: "developer"
workspace:
  root: "/tmp/ws"
`), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES", "999999")
	if _, err := Load(cfgPath); err == nil || !strings.Contains(err.Error(), "review_max_diff_bytes") {
		t.Fatalf("expected Load error for out-of-range review_max_diff_bytes env, got: %v", err)
	}

	t.Setenv("WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES", "not-an-int")
	if _, err := Load(cfgPath); err == nil || !strings.Contains(err.Error(), "WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES") {
		t.Fatalf("expected Load error for invalid int review_max_diff_bytes env, got: %v", err)
	}
}

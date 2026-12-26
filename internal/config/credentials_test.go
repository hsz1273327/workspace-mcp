package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCredentialsYAMLAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `server:
  listen_addr: "127.0.0.1:8080"
auth:
  local_dev_bypass: true
workspace:
  root: "/workspaces"
credentials:
  git:
    user_name: "Bot User"
    user_email: "bot@example.com"
    ssh_key_path: "/run/secrets/git_id_ed25519"
    ssh_known_hosts_path: "/run/secrets/known_hosts"
    ssh_strict_host_key_checking: "yes"
  github:
    token_env: "WORKSPACE_MCP_GITHUB_TOKEN"
    host: "ghe.example.com"
  gitea:
    corp:
      url: "https://gitea.example.com:3000"
      token_env: "WORKSPACE_MCP_GITEA_TOKEN"
      user: "ci-bot"
      default: true
      insecure: false
    staging:
      url: "https://staging.gitea.example.com"
      token_env: "WORKSPACE_MCP_GITEA_STAGING_TOKEN"
      user: "staging-bot"
      default: false
      insecure: true
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("loadConfigForTest() failed: %v", err)
	}
	if cfg.Credentials.Git.UserName != "Bot User" || cfg.Credentials.Git.UserEmail != "bot@example.com" {
		t.Fatalf("unexpected git identity: %+v", cfg.Credentials.Git)
	}
	if cfg.Credentials.Git.SSHKeyPath != "/run/secrets/git_id_ed25519" || cfg.Credentials.Git.SSHStrictHostKeyChecking != "yes" {
		t.Fatalf("unexpected git ssh config: %+v", cfg.Credentials.Git)
	}
	if cfg.Credentials.GitHub.TokenEnv != "WORKSPACE_MCP_GITHUB_TOKEN" || cfg.Credentials.GitHub.Host != "ghe.example.com" {
		t.Fatalf("unexpected github config: %+v", cfg.Credentials.GitHub)
	}
	if len(cfg.Credentials.Gitea) != 2 {
		t.Fatalf("expected 2 gitea logins, got %d", len(cfg.Credentials.Gitea))
	}
	corp := cfg.Credentials.Gitea["corp"]
	if corp.URL != "https://gitea.example.com:3000" || corp.TokenEnv != "WORKSPACE_MCP_GITEA_TOKEN" || corp.User != "ci-bot" || !corp.Default {
		t.Fatalf("unexpected corp gitea login: %+v", corp)
	}

	// Verify env overrides
	t.Setenv("WORKSPACE_MCP_GIT_USER_NAME", "Env User")
	t.Setenv("WORKSPACE_MCP_GIT_USER_EMAIL", "env@example.com")
	t.Setenv("WORKSPACE_MCP_GITHUB_HOST", "github.com")
	cfg2, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("loadConfigForTest() with env overrides failed: %v", err)
	}
	if cfg2.Credentials.Git.UserName != "Env User" || cfg2.Credentials.Git.UserEmail != "env@example.com" || cfg2.Credentials.GitHub.Host != "github.com" {
		t.Fatalf("env overrides did not apply: %+v", cfg2.Credentials)
	}
}

func TestValidateCredentialsErrors(t *testing.T) {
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
			name: "relative ssh_key_path",
			mutate: func(c *Config) {
				c.Credentials.Git.SSHKeyPath = "relative/id_ed25519"
			},
			wantErr: "absolute path",
		},
		{
			name: "relative ssh_known_hosts_path",
			mutate: func(c *Config) {
				c.Credentials.Git.SSHKeyPath = "/run/secrets/id_ed25519"
				c.Credentials.Git.SSHKnownHostsPath = "known_hosts"
			},
			wantErr: "absolute path",
		},
		{
			name: "ssh_known_hosts_path without ssh_key_path",
			mutate: func(c *Config) {
				c.Credentials.Git.SSHKnownHostsPath = "/run/secrets/known_hosts"
			},
			wantErr: "ssh_key_path is required",
		},
		{
			name: "ssh_strict_host_key_checking without ssh_key_path",
			mutate: func(c *Config) {
				c.Credentials.Git.SSHStrictHostKeyChecking = "yes"
			},
			wantErr: "ssh_key_path is required",
		},
		{
			name: "invalid ssh_strict_host_key_checking",
			mutate: func(c *Config) {
				c.Credentials.Git.SSHStrictHostKeyChecking = "maybe"
			},
			wantErr: "ssh_strict_host_key_checking",
		},
		{
			name: "crlf in git user_name",
			mutate: func(c *Config) {
				c.Credentials.Git.UserName = "alice\nbob"
			},
			wantErr: "user_name",
		},
		{
			name: "github host without token_env",
			mutate: func(c *Config) {
				c.Credentials.GitHub.Host = "ghe.example.com"
			},
			wantErr: "token_env is required",
		},
		{
			name: "github host with scheme",
			mutate: func(c *Config) {
				c.Credentials.GitHub.TokenEnv = "WORKSPACE_MCP_GITHUB_TOKEN"
				c.Credentials.GitHub.Host = "https://github.com"
			},
			wantErr: "credentials.github.host",
		},
		{
			name: "gitea missing url",
			mutate: func(c *Config) {
				c.Credentials.Gitea["corp"] = GiteaCredentialsConfig{
					TokenEnv: "GITEA_TOK",
				}
			},
			wantErr: ".url is required",
		},
		{
			name: "gitea embedded creds in url",
			mutate: func(c *Config) {
				c.Credentials.Gitea["corp"] = GiteaCredentialsConfig{
					URL:      "https://user:pass@gitea.example.com",
					TokenEnv: "GITEA_TOK",
				}
			},
			wantErr: "embedded credentials",
		},
		{
			name: "gitea missing token_env",
			mutate: func(c *Config) {
				c.Credentials.Gitea["corp"] = GiteaCredentialsConfig{
					URL: "https://gitea.example.com",
				}
			},
			wantErr: "token_env is required",
		},
		{
			name: "gitea multiple defaults",
			mutate: func(c *Config) {
				c.Credentials.Gitea["a"] = GiteaCredentialsConfig{
					URL:      "https://a.example.com",
					TokenEnv: "TOK_A",
					Default:  true,
				}
				c.Credentials.Gitea["b"] = GiteaCredentialsConfig{
					URL:      "https://b.example.com",
					TokenEnv: "TOK_B",
					Default:  true,
				}
			},
			wantErr: "at most one default login",
		},
		{
			name: "gitea invalid login name",
			mutate: func(c *Config) {
				c.Credentials.Gitea["bad:name"] = GiteaCredentialsConfig{
					URL:      "https://a.example.com",
					TokenEnv: "TOK_A",
				}
			},
			wantErr: "invalid credentials.gitea key",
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

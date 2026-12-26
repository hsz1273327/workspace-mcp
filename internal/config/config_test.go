package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadExampleYAMLWithEnvOverrides(t *testing.T) {
	t.Setenv("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URIS", "https://gemini.google.com/callback")

	examplePath := filepath.Join("..", "..", "config.example.yaml")
	cfg, err := loadConfigForTest(examplePath)
	if err != nil {
		t.Fatalf("loadConfigForTest(config.example.yaml) failed: %v", err)
	}

	if cfg.Server.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("unexpected listen_addr: %q", cfg.Server.ListenAddr)
	}
	if cfg.Auth.LocalDevBypass {
		t.Error("expected config.example.yaml to have local_dev_bypass=false by default")
	}
	if cfg.Auth.Mode != "oauth" || cfg.Auth.OAuth.Provider != "builtin" {
		t.Errorf("expected config.example.yaml to default to oauth/builtin, got mode=%q provider=%q", cfg.Auth.Mode, cfg.Auth.OAuth.Provider)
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
	t.Run("default config enforces oauth builtin auth without bypass", func(t *testing.T) {
		cfg := Default()
		if cfg.Auth.LocalDevBypass {
			t.Fatal("expected LocalDevBypass to default to false")
		}
		if cfg.Auth.Mode != "oauth" {
			t.Fatalf("expected default auth.mode to be oauth, got %q", cfg.Auth.Mode)
		}
		if cfg.Auth.OAuth.Provider != "builtin" {
			t.Fatalf("expected default auth.oauth.provider to be builtin, got %q", cfg.Auth.OAuth.Provider)
		}
		cfg.Workspace.Root = "/workspaces"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected validation error when oauth builtin settings are missing in default secure mode")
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

	cfg, err := loadConfigForTest(path)
	if err != nil {
		t.Fatalf("loadConfigForTest(json) failed: %v", err)
	}
	if cfg.Server.ListenAddr != "localhost:8081" {
		t.Errorf("unexpected listen_addr: %q", cfg.Server.ListenAddr)
	}
	if len(cfg.Workspace.AllowedProjects.Items()) != 2 {
		t.Errorf("expected 2 allowed projects, got %v", cfg.Workspace.AllowedProjects)
	}
}

func TestAllowedHostsAndOAuthConfigValidation(t *testing.T) {
	t.Run("allowed_hosts accepts hostnames and host:port and rejects URLs/paths", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		cfg.Server.AllowedHosts = []string{"mcp.example.com", "tunnel.example.com:8443"}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid allowed_hosts to succeed, got: %v", err)
		}

		cfg.Server.AllowedHosts = []string{"https://mcp.example.com"}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected URL scheme in allowed_hosts to be rejected")
		}

		cfg.Server.AllowedHosts = []string{"mcp.example.com/mcp"}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected path in allowed_hosts to be rejected")
		}

		for _, badHost := range []string{"mcp.example.com:http", "mcp.example.com:99999", "mcp.example.com:0"} {
			cfg.Server.AllowedHosts = []string{badHost}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected invalid host:port %q to be rejected", badHost)
			}
		}
	})

	t.Run("external oauth mode requires public_url, issuer, audience, and identity allowlist", func(t *testing.T) {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "external"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected missing oauth fields to fail validation")
		}

		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Issuer = "https://accounts.google.com"
		cfg.Auth.OAuth.Audience = "client-id.apps.googleusercontent.com"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected missing allowed_emails/allowed_subjects to fail validation")
		}

		cfg.Auth.OAuth.AllowedEmails = []string{"owner@example.com"}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid external oauth config to succeed, got: %v", err)
		}
	})

	t.Run("oauth public_url rejects query, fragment, userinfo, and header-breaking chars", func(t *testing.T) {
		for _, badURL := range []string{
			"https://mcp.example.com?foo=bar",
			"https://mcp.example.com#frag",
			"https://user:pass@mcp.example.com",
			`https://mcp.example.com/"evil`,
		} {
			cfg := Default()
			cfg.Workspace.Root = "/workspaces"
			cfg.Auth.Mode = "oauth"
			cfg.Auth.OAuth.Provider = "external"
			cfg.Auth.OAuth.PublicURL = badURL
			cfg.Auth.OAuth.Issuer = "https://accounts.google.com"
			cfg.Auth.OAuth.Audience = "aud-123"
			cfg.Auth.OAuth.AllowedEmails = []string{"owner@example.com"}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected invalid public_url %q to be rejected", badURL)
			}
		}
	})

	t.Run("env overrides populate allowed_hosts and external oauth settings", func(t *testing.T) {
		t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", "/workspaces")
		t.Setenv("WORKSPACE_MCP_ALLOWED_HOSTS", "mcp.example.com, alt.example.com")
		t.Setenv("WORKSPACE_MCP_AUTH_MODE", "oauth")
		t.Setenv("WORKSPACE_MCP_OAUTH_PROVIDER", "external")
		t.Setenv("WORKSPACE_MCP_OAUTH_PUBLIC_URL", "https://mcp.example.com")
		t.Setenv("WORKSPACE_MCP_OAUTH_ISSUER", "https://accounts.google.com")
		t.Setenv("WORKSPACE_MCP_OAUTH_AUDIENCE", "aud-123")
		t.Setenv("WORKSPACE_MCP_OAUTH_ALLOWED_EMAILS", "me@example.com")

		cfg, err := loadConfigForTest("")
		if err != nil {
			t.Fatalf("expected env-configured oauth config to load, got: %v", err)
		}
		if len(cfg.Server.AllowedHosts) != 2 || cfg.Server.AllowedHosts[0] != "mcp.example.com" {
			t.Fatalf("unexpected allowed_hosts: %v", cfg.Server.AllowedHosts)
		}
		if cfg.Auth.Mode != "oauth" || cfg.Auth.OAuth.Provider != "external" || cfg.Auth.OAuth.Audience != "aud-123" {
			t.Fatalf("unexpected oauth config: %+v", cfg.Auth)
		}
	})
}

func TestHostAliasesAndSyncTimeoutDefault(t *testing.T) {
	cfg := Default()
	if cfg.Execution.MaxSyncTimeout.Duration != 45*time.Second {
		t.Fatalf("expected default MaxSyncTimeout 45s, got %v", cfg.Execution.MaxSyncTimeout.Duration)
	}
	cfg.Workspace.Root = "/workspaces"
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.HostAliases = map[string]string{
		"mygitea": "gitea.internal.example.com:3000",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid host_aliases to succeed, got: %v", err)
	}

	cfg.Workspace.HostAliases = map[string]string{
		"bad.alias": "gitea.internal.example.com",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected dot-containing host_aliases key to be rejected")
	}

	cfg.Workspace.HostAliases = map[string]string{
		"mygitea": "https://gitea.internal.example.com",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected URL scheme in host_aliases target to be rejected")
	}

	t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", "/workspaces")
	t.Setenv("WORKSPACE_MCP_LOCAL_DEV_BYPASS", "true")
	t.Setenv("WORKSPACE_MCP_HOST_ALIASES", "corp=git.corp.example.com,gitea=gitea.local:3000")
	loaded, err := loadConfigForTest("")
	if err != nil {
		t.Fatalf("Load with WORKSPACE_MCP_HOST_ALIASES failed: %v", err)
	}
	if loaded.Workspace.HostAliases["corp"] != "git.corp.example.com" || loaded.Workspace.HostAliases["gitea"] != "gitea.local:3000" {
		t.Fatalf("unexpected loaded host_aliases: %+v", loaded.Workspace.HostAliases)
	}
}
func TestAllowedCloneHostsConfigValidationAndEnvOverride(t *testing.T) {
	cfg := Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = t.TempDir()
	cfg.Workspace.AllowedCloneHosts = []string{"git.corp.example.com", "gitea.internal:3000"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid allowed_clone_hosts config, got %v", err)
	}
	bad := Default()
	bad.Auth.LocalDevBypass = true
	bad.Workspace.Root = t.TempDir()
	bad.Workspace.AllowedCloneHosts = []string{"https://git.corp.example.com"}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "allowed_clone_hosts") {
		t.Fatalf("expected URL scheme in allowed_clone_hosts to be rejected, got %v", err)
	}

	t.Setenv("WORKSPACE_MCP_WORKSPACE_ROOT", "/workspaces")
	t.Setenv("WORKSPACE_MCP_LOCAL_DEV_BYPASS", "true")
	t.Setenv("WORKSPACE_MCP_ALLOWED_CLONE_HOSTS", "git.corp.example.com,gitea.internal:3000")
	loaded, err := loadConfigForTest("")
	if err != nil {
		t.Fatalf("Load with WORKSPACE_MCP_ALLOWED_CLONE_HOSTS failed: %v", err)
	}
	if len(loaded.Workspace.AllowedCloneHosts) != 2 || loaded.Workspace.AllowedCloneHosts[0] != "git.corp.example.com" || loaded.Workspace.AllowedCloneHosts[1] != "gitea.internal:3000" {
		t.Fatalf("unexpected loaded allowed_clone_hosts: %v", loaded.Workspace.AllowedCloneHosts)
	}
}

func TestValidateWebhookNotification(t *testing.T) {
	cfg := Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = t.TempDir()
	cfg.Notifications.Webhook.Enabled = true
	cfg.Notifications.Webhook.URL = "https://hooks.example.com/workspace-mcp"
	cfg.Notifications.Webhook.BearerTokenEnv = "WORKSPACE_MCP_WEBHOOK_BEARER_TOKEN"
	cfg.Notifications.Webhook.SecretEnv = "WORKSPACE_MCP_WEBHOOK_SECRET"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid webhook config, got %v", err)
	}

	// Reject embedded URL credentials
	badCreds := *cfg
	badCreds.Notifications.Webhook.URL = "https://user:pass@hooks.example.com/notify"
	if err := badCreds.Validate(); err == nil {
		t.Fatalf("expected error for embedded webhook URL credentials")
	}

	// Reject invalid status
	badStatus := *cfg
	badStatus.Notifications.Webhook.OnStatuses = []string{"running"}
	if err := badStatus.Validate(); err == nil {
		t.Fatalf("expected error for invalid webhook on_statuses entry")
	}

	// Reject missing URL when enabled
	missingURL := *cfg
	missingURL.Notifications.Webhook.URL = ""
	if err := missingURL.Validate(); err == nil {
		t.Fatalf("expected error for empty webhook url when enabled")
	}
}
func TestTasksUIAndBGTaskRetentionConfig(t *testing.T) {
	cfg := Default()
	if !cfg.Server.TasksUIEnabled || cfg.Server.TasksPath != "/tasks" {
		t.Fatalf("unexpected default tasks UI config: enabled=%v path=%q", cfg.Server.TasksUIEnabled, cfg.Server.TasksPath)
	}
	if cfg.Execution.BGTaskRetention.Duration != 48*time.Hour {
		t.Fatalf("expected default bg_task_retention 48h, got %v", cfg.Execution.BGTaskRetention.Duration)
	}

	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = t.TempDir()
	cfg.Execution.BGTaskRetention = Duration{Duration: -time.Second}
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for negative bg_task_retention")
	}

	cfg.Execution.BGTaskRetention = Duration{Duration: 48 * time.Hour}
	cfg.Server.TasksPath = "/"
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for root tasks_path")
	}
}

func TestCredentialsGitHostsYAMLAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
workspace:
  root: "` + dir + `"
auth:
  local_dev_bypass: true
credentials:
  git:
    user_name: "Global Bot"
    user_email: "global@example.com"
    hosts:
      github.com:
        user_name: "Personal Name"
        user_email: "personal@gmail.com"
        ssh_key_path: "/run/secrets/github_ed25519"
        ssh_known_hosts_path: "/run/secrets/github_known_hosts"
        ssh_strict_host_key_checking: "yes"
      "gitea.internal:3000":
        user_name: "Internal Bot"
        user_email: "bot@internal.local"
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("Load valid per-host git credentials failed: %v", err)
	}
	if got := cfg.Credentials.Git.Hosts["github.com"].UserEmail; got != "personal@gmail.com" {
		t.Fatalf("unexpected github.com email: %q", got)
	}
	if got := cfg.Credentials.Git.Hosts["gitea.internal:3000"].UserName; got != "Internal Bot" {
		t.Fatalf("unexpected gitea.internal:3000 user_name: %q", got)
	}

	// Duplicate case-insensitive host keys must fail closed.
	dupCfg := Default()
	dupCfg.Workspace.Root = dir
	dupCfg.Auth.LocalDevBypass = true
	dupCfg.Credentials.Git.Hosts = map[string]GitHostCredentialsConfig{
		"GitHub.com": {UserName: "A"},
		"github.com": {UserName: "B"},
	}
	if err := dupCfg.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate credentials.git.hosts") {
		t.Fatalf("expected duplicate host error, got: %v", err)
	}

	// Invalid host keys (scheme / path) must fail closed.
	for _, badHost := range []string{"https://github.com", "github.com/org", "bad host", "gitea.local:notaport"} {
		badCfg := Default()
		badCfg.Workspace.Root = dir
		badCfg.Auth.LocalDevBypass = true
		badCfg.Credentials.Git.Hosts = map[string]GitHostCredentialsConfig{
			badHost: {UserName: "Bot"},
		}
		if err := badCfg.Validate(); err == nil {
			t.Fatalf("expected validation error for bad host %q", badHost)
		}
	}

	// Invalid ssh_strict_host_key_checking must fail closed.
	badStrict := Default()
	badStrict.Workspace.Root = dir
	badStrict.Auth.LocalDevBypass = true
	badStrict.Credentials.Git.Hosts = map[string]GitHostCredentialsConfig{
		"github.com": {
			SSHKeyPath:               "/run/secrets/github_ed25519",
			SSHStrictHostKeyChecking: "invalid",
		},
	}
	if err := badStrict.Validate(); err == nil {
		t.Fatalf("expected error for invalid ssh_strict_host_key_checking")
	}

	// ssh_known_hosts_path without host or global ssh_key_path must fail closed.
	noKey := Default()
	noKey.Workspace.Root = dir
	noKey.Auth.LocalDevBypass = true
	noKey.Credentials.Git.Hosts = map[string]GitHostCredentialsConfig{
		"github.com": {
			SSHKnownHostsPath: "/run/secrets/known_hosts",
		},
	}
	if err := noKey.Validate(); err == nil {
		t.Fatalf("expected error when ssh_known_hosts_path is set without effective ssh_key_path")
	}
}

func TestExecutionSandboxConfigValidationAndEnv(t *testing.T) {
	cfg := Default()
	if cfg.Execution.Sandbox.Mode != "landlock" {
		t.Fatalf("expected default execution.sandbox.mode=landlock, got %q", cfg.Execution.Sandbox.Mode)
	}
	if cfg.Execution.Sandbox.BlockTCP {
		t.Fatal("expected default execution.sandbox.block_tcp=false")
	}

	t.Setenv("WORKSPACE_MCP_SANDBOX_MODE", "off")
	t.Setenv("WORKSPACE_MCP_SANDBOX_EXTRA_RO_PATHS", "/opt/py/lib,/opt/extra")
	t.Setenv("WORKSPACE_MCP_SANDBOX_EXTRA_RW_PATHS", "/var/cache/py")
	t.Setenv("WORKSPACE_MCP_SANDBOX_BLOCK_TCP", "true")
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatalf("applyEnvOverrides: %v", err)
	}
	if cfg.Execution.Sandbox.Mode != "off" {
		t.Fatalf("expected env override execution.sandbox.mode=off, got %q", cfg.Execution.Sandbox.Mode)
	}
	if len(cfg.Execution.Sandbox.ExtraROPaths) != 2 || cfg.Execution.Sandbox.ExtraROPaths[0] != "/opt/py/lib" {
		t.Fatalf("unexpected extra RO paths: %v", cfg.Execution.Sandbox.ExtraROPaths)
	}
	if len(cfg.Execution.Sandbox.ExtraRWPaths) != 1 || cfg.Execution.Sandbox.ExtraRWPaths[0] != "/var/cache/py" {
		t.Fatalf("unexpected extra RW paths: %v", cfg.Execution.Sandbox.ExtraRWPaths)
	}
	if !cfg.Execution.Sandbox.BlockTCP {
		t.Fatal("expected env override execution.sandbox.block_tcp=true")
	}

	cfg.Execution.Sandbox.Mode = "bogus"
	cfg.Auth.LocalDevBypass = true
	cfg.Server.ListenAddr = "127.0.0.1:8080"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid execution.sandbox.mode to fail validation")
	}

	cfg.Execution.Sandbox.Mode = "landlock"
	cfg.Execution.Sandbox.ExtraROPaths = []string{"relative/path"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected relative execution.sandbox.extra_ro_paths entry to fail validation")
	}

	cfg.Execution.Sandbox.ExtraROPaths = nil
	cfg.Execution.Sandbox.ExtraRWPaths = []string{"relative/rw"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected relative execution.sandbox.extra_rw_paths entry to fail validation")
	}

	cfg.Execution.Sandbox.ExtraRWPaths = nil
	cfg.Execution.Sandbox.Mode = "off"
	cfg.Execution.Sandbox.BlockTCP = true
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected execution.sandbox.block_tcp=true with mode=off to fail validation")
	}
}

func TestExecutionSandboxConfigLoadYAML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sandbox.yaml")
	yamlContent := `server:
  listen_addr: "127.0.0.1:8080"
auth:
  local_dev_bypass: true
workspace:
  root: "` + dir + `"
execution:
  sandbox:
    mode: "auto"
    extra_ro_paths:
      - "/opt/tools"
      - "/opt/venvs"
    extra_rw_paths:
      - "/var/cache/pip"
    block_tcp: true
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	cfg, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("loadConfigForTest() failed: %v", err)
	}
	if cfg.Execution.Sandbox.Mode != "auto" {
		t.Fatalf("expected execution.sandbox.mode=auto, got %q", cfg.Execution.Sandbox.Mode)
	}
	if len(cfg.Execution.Sandbox.ExtraROPaths) != 2 || cfg.Execution.Sandbox.ExtraROPaths[0] != "/opt/tools" || cfg.Execution.Sandbox.ExtraROPaths[1] != "/opt/venvs" {
		t.Fatalf("unexpected execution.sandbox.extra_ro_paths: %v", cfg.Execution.Sandbox.ExtraROPaths)
	}
	if len(cfg.Execution.Sandbox.ExtraRWPaths) != 1 || cfg.Execution.Sandbox.ExtraRWPaths[0] != "/var/cache/pip" {
		t.Fatalf("unexpected execution.sandbox.extra_rw_paths: %v", cfg.Execution.Sandbox.ExtraRWPaths)
	}
	if !cfg.Execution.Sandbox.BlockTCP {
		t.Fatal("expected execution.sandbox.block_tcp=true")
	}
}

func TestTrustedProxiesAndSubagentContainerConfig(t *testing.T) {
	cfg := Default()
	if cfg.Sideload.Subagent.Container.PidsLimit != 256 || cfg.Sideload.Subagent.Container.Memory != "2g" || cfg.Sideload.Subagent.Container.CPUs != "2.0" {
		t.Fatalf("unexpected default subagent.container limits: %+v", cfg.Sideload.Subagent.Container)
	}

	t.Setenv("WORKSPACE_MCP_TRUSTED_PROXIES", "127.0.0.1,172.16.0.0/12")
	t.Setenv("WORKSPACE_MCP_CLIENT_IP_HEADER", "CF-Connecting-IP")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_PIDS_LIMIT", "128")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_MEMORY", "1g")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_CPUS", "1.5")
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatalf("applyEnvOverrides: %v", err)
	}

	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true
	cfg.Server.ListenAddr = "127.0.0.1:8080"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid trusted_proxies + subagent.container config, got: %v", err)
	}

	cfg.Server.TrustedProxies = []string{"bad-cidr/99"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid trusted_proxies CIDR to fail validation")
	}
}

func TestSubagentReviewHTTPLimitsConfig(t *testing.T) {
	cfg := Default()
	if cfg.Sideload.Subagent.ReviewHTTP.MaxConcurrent != 2 || cfg.Sideload.Subagent.ReviewHTTP.RateLimitPerMin != 10 {
		t.Fatalf("unexpected default review_http limits: %+v", cfg.Sideload.Subagent.ReviewHTTP)
	}
	t.Setenv("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_MAX_CONCURRENT", "4")
	t.Setenv("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_RATE_LIMIT_PER_MIN", "20")
	if err := applyEnvOverrides(cfg); err != nil {
		t.Fatalf("applyEnvOverrides: %v", err)
	}
	if cfg.Sideload.Subagent.ReviewHTTP.MaxConcurrent != 4 || cfg.Sideload.Subagent.ReviewHTTP.RateLimitPerMin != 20 {
		t.Fatalf("unexpected env-overridden review_http limits: %+v", cfg.Sideload.Subagent.ReviewHTTP)
	}

	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true
	cfg.Server.ListenAddr = "127.0.0.1:8080"
	cfg.Sideload.Subagent.Enabled = true
	cfg.Sideload.Subagent.Runtime = "direct"
	cfg.Sideload.Subagent.ReviewHTTP.Enabled = true
	cfg.Sideload.Subagent.ReviewHTTP.BearerTokenEnv = "TEST_REVIEW_TOKEN"
	cfg.Sideload.Subagent.ReviewHTTP.MaxConcurrent = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected negative review_http.max_concurrent to fail validation")
	}
}

func TestValidateServerEndpointPathsAndCollisions(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name: "mcp_path missing leading slash",
			mutate: func(c *Config) {
				c.Server.MCPPath = "mcp"
			},
			wantErr: "invalid server.mcp_path",
		},
		{
			name: "health_path contains space",
			mutate: func(c *Config) {
				c.Server.HealthPath = "/health z"
			},
			wantErr: "invalid server.health_path",
		},
		{
			name: "health_path cannot be root",
			mutate: func(c *Config) {
				c.Server.HealthPath = "/"
			},
			wantErr: "invalid server.health_path",
		},
		{
			name: "mcp_path collides with health_path",
			mutate: func(c *Config) {
				c.Server.MCPPath = "/healthz"
			},
			wantErr: "must not collide",
		},
		{
			name: "mcp_path collides with favicon",
			mutate: func(c *Config) {
				c.Server.MCPPath = "/favicon.ico"
			},
			wantErr: "conflicts with reserved server endpoint",
		},
		{
			name: "health_path collides with preview prefix",
			mutate: func(c *Config) {
				c.Server.HealthPath = "/preview/health"
			},
			wantErr: "conflicts with reserved /preview/ route prefix",
		},
		{
			name: "mcp_path collides with oauth token route",
			mutate: func(c *Config) {
				c.Server.MCPPath = "/oauth/token"
			},
			wantErr: "conflicts with reserved server endpoint",
		},
		{
			name: "mcp_path collides with tasks_path subtree",
			mutate: func(c *Config) {
				c.Server.TasksUIEnabled = true
				c.Server.TasksPath = "/tasks"
				c.Server.MCPPath = "/tasks/mcp"
			},
			wantErr: "must not collide with mcp_path",
		},
		{
			name: "health_path collides with dynamic oauth protected-resource metadata route",
			mutate: func(c *Config) {
				c.Server.MCPPath = "/mcp"
				c.Server.HealthPath = "/.well-known/oauth-protected-resource/mcp"
			},
			wantErr: "conflicts with reserved server endpoint",
		},
		{
			name: "trailing-slash mcp_path rejected as unclean endpoint path",
			mutate: func(c *Config) {
				c.Server.MCPPath = "/mcp/"
				c.Server.HealthPath = "/.well-known/oauth-protected-resource/mcp"
			},
			wantErr: "must be a clean path",
		},
		{
			name: "tasks_path collides with dynamic oauth protected-resource metadata route",
			mutate: func(c *Config) {
				c.Server.MCPPath = "/api"
				c.Server.TasksUIEnabled = true
				c.Server.TasksPath = "/.well-known/oauth-protected-resource/api"
			},
			wantErr: "conflicts with reserved server endpoint",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Auth.LocalDevBypass = true
			cfg.Server.ListenAddr = "127.0.0.1:8080"
			cfg.Workspace.Root = t.TempDir()
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}

	t.Run("root mcp_path does not reserve dynamic metadata subpath", func(t *testing.T) {
		cfg := Default()
		cfg.Auth.LocalDevBypass = true
		cfg.Server.ListenAddr = "127.0.0.1:8080"
		cfg.Workspace.Root = t.TempDir()
		cfg.Server.MCPPath = "/"
		cfg.Server.HealthPath = "/.well-known/oauth-protected-resource/mcp"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected root mcp_path not to reserve subpath, got: %v", err)
		}
	})
}

func TestConfigSecretEnvNames(t *testing.T) {
	cfg := Default()
	cfg.Credentials.GitHub.TokenEnv = "GH_PAT_CUSTOM"
	cfg.Credentials.Gitea = map[string]GiteaCredentialsConfig{
		"git.example.com": {TokenEnv: "GITEA_PAT"},
	}
	cfg.Notifications.Email.PasswordEnv = "SMTP_PASS"
	cfg.Notifications.Webhook.SecretEnv = "WEBHOOK_HMAC"
	cfg.Sideload.Subagent.APIKeyEnvs = []string{"MY_LLM_AUTH", "GITEA_PAT"}
	cfg.Sideload.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_CI_BEARER"
	cfg.Sideload.Assets.SyncBasicAuthPassEnv = "RCLONE_PASS"

	names := cfg.SecretEnvNames()
	want := []string{"GH_PAT_CUSTOM", "GITEA_PAT", "SMTP_PASS", "WEBHOOK_HMAC", "MY_LLM_AUTH", "REVIEW_CI_BEARER", "RCLONE_PASS"}
	gotSet := make(map[string]bool, len(names))
	for _, n := range names {
		gotSet[n] = true
	}
	for _, w := range want {
		if !gotSet[w] {
			t.Errorf("SecretEnvNames() missing %q (got %v)", w, names)
		}
	}
}

func TestLoadRejectsUnknownFieldsAndTabIndent(t *testing.T) {
	dir := t.TempDir()

	yamlTypo := filepath.Join(dir, "typo.yaml")
	if err := os.WriteFile(yamlTypo, []byte("workspace:\n  allowed_project:\n    - github.com/acme/repo\n"), 0o600); err != nil {
		t.Fatalf("write typo.yaml: %v", err)
	}
	if _, err := loadConfigForTest(yamlTypo); err == nil {
		t.Fatalf("expected Load to reject unknown YAML field allowed_project")
	}

	jsonTypo := filepath.Join(dir, "typo.json")
	if err := os.WriteFile(jsonTypo, []byte(`{"workspace":{"allowed_project":["github.com/acme/repo"]}}`), 0o600); err != nil {
		t.Fatalf("write typo.json: %v", err)
	}
	if _, err := loadConfigForTest(jsonTypo); err == nil {
		t.Fatalf("expected Load to reject unknown JSON field allowed_project")
	}

	yamlTab := filepath.Join(dir, "tab.yaml")
	if err := os.WriteFile(yamlTab, []byte("workspace:\n\tallowed_projects:\n\t  - github.com/acme/repo\n"), 0o600); err != nil {
		t.Fatalf("write tab.yaml: %v", err)
	}
	if _, err := loadConfigForTest(yamlTab); err == nil {
		t.Fatalf("expected Load to reject tab-indented YAML")
	}
}

func TestBuiltinClientsRequireOAuthBuiltinMode(t *testing.T) {
	base := func() *Config {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = false
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "builtin"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
		cfg.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
			"reader": {Role: "reviewer"},
		}
		return cfg
	}

	// Positive control: per-client RBAC under oauth/builtin remains valid.
	if err := base().Validate(); err != nil {
		t.Fatalf("expected oauth/builtin clients config to be valid, got: %v", err)
	}

	t.Run("both mode rejects builtin clients", func(t *testing.T) {
		cfg := base()
		cfg.Auth.Mode = "both"
		cfg.Auth.CloudflareAccess.TeamDomain = "https://team.cloudflareaccess.com"
		cfg.Auth.CloudflareAccess.Audience = "cf-aud"
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "auth.oauth.builtin.clients requires auth.mode=oauth") {
			t.Fatalf("expected both mode + builtin clients to fail validation, got: %v", err)
		}
	})

	t.Run("cloudflare_access mode rejects builtin clients", func(t *testing.T) {
		cfg := base()
		cfg.Auth.Mode = "cloudflare_access"
		cfg.Auth.CloudflareAccess.TeamDomain = "https://team.cloudflareaccess.com"
		cfg.Auth.CloudflareAccess.Audience = "cf-aud"
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "auth.oauth.builtin.clients requires auth.mode=oauth") {
			t.Fatalf("expected cloudflare_access mode + builtin clients to fail validation, got: %v", err)
		}
	})

	t.Run("external oauth provider rejects builtin clients", func(t *testing.T) {
		cfg := base()
		cfg.Auth.OAuth.Provider = "external"
		cfg.Auth.OAuth.Issuer = "https://accounts.google.com"
		cfg.Auth.OAuth.Audience = "client-id.apps.googleusercontent.com"
		cfg.Auth.OAuth.AllowedEmails = []string{"owner@example.com"}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "auth.oauth.provider=builtin") {
			t.Fatalf("expected external provider + builtin clients to fail validation, got: %v", err)
		}
	})
}

func TestSubagentDirectBinaryRejectsRelativePath(t *testing.T) {
	for _, bad := range []string{"./pi", "bin/pi", "../pi"} {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		cfg.Sideload.Subagent.Enabled = true
		cfg.Sideload.Subagent.Runtime = "direct"
		cfg.Sideload.Subagent.Binary = bad
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "must be an absolute path or a bare command name") {
			t.Fatalf("expected relative subagent.binary %q to fail validation, got: %v", bad, err)
		}
	}
	for _, good := range []string{"pi", "/usr/local/bin/pi"} {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		cfg.Sideload.Subagent.Enabled = true
		cfg.Sideload.Subagent.Runtime = "direct"
		cfg.Sideload.Subagent.Binary = good
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected subagent.binary %q to pass validation, got: %v", good, err)
		}
	}
}

func TestControlCLIForgeWorkflowConfigValidation(t *testing.T) {
	newValid := func() *Config {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		return cfg
	}

	for _, badPrefix := range []string{"", "   ", "doc/\nfix/"} {
		cfg := newValid()
		cfg.Execution.ControlCLI.ForgeWorkflow.ExemptPrefixes = []string{badPrefix}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected invalid exempt_prefixes %q to fail validation", badPrefix)
		}
	}
	for _, badDir := range []string{"/etc/templates", "../outside", "a/../../outside", "a..b", "dir\x00bad", "dir\nline2"} {
		cfg := newValid()
		cfg.Execution.ControlCLI.ForgeWorkflow.TemplateDir = badDir
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected invalid template_dir %q to fail validation", badDir)
		}
	}

	cfg := newValid()
	cfg.Execution.ControlCLI.ForgeWorkflow.ExemptPrefixes = []string{"doc/", "hotfix/"}
	cfg.Execution.ControlCLI.ForgeWorkflow.TemplateDir = ".workspace-mcp/templates"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid forge_workflow config to pass, got: %v", err)
	}
}

func TestGitCommitPolicyGlobValidation(t *testing.T) {
	newValid := func() *Config {
		cfg := Default()
		cfg.Workspace.Root = "/workspaces"
		cfg.Auth.LocalDevBypass = true
		return cfg
	}

	for _, bad := range []string{"", " docs/**", "unclosed[abc", "bad[z-a]", "bad[]a]", "../escape/**", ".git/**"} {
		cfg := newValid()
		cfg.Execution.ControlCLI.GitCommitPolicy.PublicSurfaceGlobs = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected malformed top-level public_surface_globs %q to fail validation", bad)
		}

		cfg2 := newValid()
		cfg2.Execution.ControlCLI.GitCommitPolicy.DocGlobs = []string{bad}
		if err := cfg2.Validate(); err == nil {
			t.Fatalf("expected malformed top-level doc_globs %q to fail validation", bad)
		}

		cfg3 := newValid()
		cfg3.Execution.ControlCLI.GitCommitPolicy.Projects = map[string]GitCommitProjectPolicy{
			"github.com/org/repo": {PublicSurfaceGlobs: []string{bad}},
		}
		if err := cfg3.Validate(); err == nil {
			t.Fatalf("expected malformed project public_surface_globs %q to fail validation", bad)
		}

		cfg4 := newValid()
		cfg4.Execution.ControlCLI.GitCommitPolicy.Projects = map[string]GitCommitProjectPolicy{
			"github.com/org/repo": {DocGlobs: []string{bad}},
		}
		if err := cfg4.Validate(); err == nil {
			t.Fatalf("expected malformed project doc_globs %q to fail validation", bad)
		}
	}
}

func TestValidateRolePathGlobBangLiteralParity(t *testing.T) {
	if !validSegmentGlobRanges("[!]") {
		t.Fatalf("validSegmentGlobRanges([!]) = false, want true (literal '!' matching path.Match)")
	}
	if !validSegmentGlobRanges("[!a-z]") {
		t.Fatalf("validSegmentGlobRanges([!a-z]) = false, want true")
	}
}

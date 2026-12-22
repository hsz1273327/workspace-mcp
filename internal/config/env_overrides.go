package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func applyEnvOverrides(cfg *Config) error {
	steps := []func(*Config) error{
		applyServerWorkspaceEnvOverrides,
		applyAssetsPreviewEnvOverrides,
		applyAuthEnvOverrides,
		applyRuntimeExecCredentialsEnvOverrides,
		applySubagentEnvOverrides,
		applyLoggingNotifyEnvOverrides,
	}
	for _, step := range steps {
		if err := step(cfg); err != nil {
			return err
		}
	}
	return nil
}

func applyServerWorkspaceEnvOverrides(cfg *Config) error {
	overrideString("WORKSPACE_MCP_LISTEN_ADDR", &cfg.Server.ListenAddr)
	if err := overrideBool("WORKSPACE_MCP_TASKS_UI_ENABLED", &cfg.Server.TasksUIEnabled); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_TASKS_PATH", &cfg.Server.TasksPath)
	if err := overrideDuration("WORKSPACE_MCP_BG_TASK_RETENTION", &cfg.Execution.BGTaskRetention); err != nil {
		return err
	}
	overrideCSV("WORKSPACE_MCP_ALLOWED_HOSTS", &cfg.Server.AllowedHosts)
	overrideCSV("WORKSPACE_MCP_TRUSTED_PROXIES", &cfg.Server.TrustedProxies)
	overrideString("WORKSPACE_MCP_CLIENT_IP_HEADER", &cfg.Server.ClientIPHeader)
	overrideString("WORKSPACE_MCP_WORKSPACE_ROOT", &cfg.Workspace.Root)
	overrideCSV("WORKSPACE_MCP_ALLOWED_CLONE_HOSTS", &cfg.Workspace.AllowedCloneHosts)
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_HOST_ALIASES")); v != "" {
		if cfg.Workspace.HostAliases == nil {
			cfg.Workspace.HostAliases = map[string]string{}
		}
		for _, pair := range splitCSV(v) {
			k, hostVal, ok := strings.Cut(pair, "=")
			if ok {
				k = strings.TrimSpace(k)
				hostVal = strings.TrimSpace(hostVal)
				if k != "" && hostVal != "" {
					cfg.Workspace.HostAliases[k] = hostVal
				}
			}
		}
	}
	return nil
}

func applyAssetsPreviewEnvOverrides(cfg *Config) error {
	overrideString("WORKSPACE_MCP_ASSETS_INBOX_DIR", &cfg.Assets.InboxDir)
	if err := overrideInt64("WORKSPACE_MCP_ASSETS_MAX_IMPORT_BYTES", &cfg.Assets.MaxImportBytes); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_ASSETS_SYNC_URL", &cfg.Assets.SyncURL)
	overrideString("WORKSPACE_MCP_ASSETS_SYNC_STATUS_URL", &cfg.Assets.SyncStatusURL)
	overrideString("WORKSPACE_MCP_ASSETS_SYNC_PAYLOAD", &cfg.Assets.SyncPayload)
	overrideString("WORKSPACE_MCP_ASSETS_SYNC_BASIC_AUTH_USER", &cfg.Assets.SyncBasicAuthUser)
	overrideString("WORKSPACE_MCP_ASSETS_SYNC_BASIC_AUTH_PASSWORD_ENV", &cfg.Assets.SyncBasicAuthPassEnv)
	overrideString("WORKSPACE_MCP_ASSETS_SYNC_BEARER_TOKEN_ENV", &cfg.Assets.SyncBearerTokenEnv)
	if err := overrideDuration("WORKSPACE_MCP_ASSETS_SYNC_TIMEOUT", &cfg.Assets.SyncTimeout); err != nil {
		return err
	}

	overrideString("WORKSPACE_MCP_ASSETS_OUTBOX_DIR", &cfg.Assets.OutboxDir)
	if err := overrideInt64("WORKSPACE_MCP_ASSETS_MAX_EXPORT_BYTES", &cfg.Assets.MaxExportBytes); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_URL", &cfg.Assets.OutboxSyncURL)
	overrideString("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_STATUS_URL", &cfg.Assets.OutboxSyncStatusURL)
	overrideString("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_PAYLOAD", &cfg.Assets.OutboxSyncPayload)
	overrideString("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_USER", &cfg.Assets.OutboxSyncBasicAuthUser)
	overrideString("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_PASSWORD_ENV", &cfg.Assets.OutboxSyncBasicAuthPassEnv)
	overrideString("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BEARER_TOKEN_ENV", &cfg.Assets.OutboxSyncBearerTokenEnv)
	if err := overrideDuration("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_TIMEOUT", &cfg.Assets.OutboxSyncTimeout); err != nil {
		return err
	}

	overrideString("WORKSPACE_MCP_PREVIEW_REDIS_URL", &cfg.Preview.RedisURL)
	overrideString("WORKSPACE_MCP_PREVIEW_REDIS_PASSWORD_ENV", &cfg.Preview.RedisPasswordEnv)
	overrideString("WORKSPACE_MCP_PREVIEW_KEY_PREFIX", &cfg.Preview.KeyPrefix)
	overrideString("WORKSPACE_MCP_PREVIEW_PUBLIC_URL", &cfg.Preview.PublicURL)
	overrideString("WORKSPACE_MCP_PREVIEW_SIGNING_SECRET_ENV", &cfg.Preview.SigningSecretEnv)
	if err := overrideDuration("WORKSPACE_MCP_PREVIEW_DEFAULT_TTL", &cfg.Preview.DefaultTTL); err != nil {
		return err
	}
	if err := overrideDuration("WORKSPACE_MCP_PREVIEW_MAX_TTL", &cfg.Preview.MaxTTL); err != nil {
		return err
	}
	if err := overrideInt64("WORKSPACE_MCP_PREVIEW_MAX_FILE_BYTES", &cfg.Preview.MaxFileBytes); err != nil {
		return err
	}
	if err := overrideDuration("WORKSPACE_MCP_PREVIEW_DIAL_TIMEOUT", &cfg.Preview.DialTimeout); err != nil {
		return err
	}
	return overrideDuration("WORKSPACE_MCP_PREVIEW_IO_TIMEOUT", &cfg.Preview.IOTimeout)
}

func applyAuthEnvOverrides(cfg *Config) error {
	if err := overrideBool("WORKSPACE_MCP_LOCAL_DEV_BYPASS", &cfg.Auth.LocalDevBypass); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_CF_TEAM_DOMAIN", &cfg.Auth.CloudflareAccess.TeamDomain)
	overrideString("WORKSPACE_MCP_CF_AUDIENCE", &cfg.Auth.CloudflareAccess.Audience)
	overrideString("WORKSPACE_MCP_AUTH_MODE", &cfg.Auth.Mode)
	overrideString("WORKSPACE_MCP_OAUTH_PROVIDER", &cfg.Auth.OAuth.Provider)
	overrideString("WORKSPACE_MCP_OAUTH_PUBLIC_URL", &cfg.Auth.OAuth.PublicURL)
	overrideString("WORKSPACE_MCP_OAUTH_ISSUER", &cfg.Auth.OAuth.Issuer)
	overrideString("WORKSPACE_MCP_OAUTH_JWKS_URL", &cfg.Auth.OAuth.JWKSURL)
	overrideString("WORKSPACE_MCP_OAUTH_USERINFO_URL", &cfg.Auth.OAuth.UserInfoURL)
	overrideString("WORKSPACE_MCP_OAUTH_TOKENINFO_URL", &cfg.Auth.OAuth.TokenInfoURL)
	overrideString("WORKSPACE_MCP_OAUTH_OPAQUE_TOKEN_MODE", &cfg.Auth.OAuth.OpaqueTokenMode)
	if err := overrideDuration("WORKSPACE_MCP_OAUTH_OPAQUE_CACHE_TTL", &cfg.Auth.OAuth.OpaqueCacheTTL); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_OAUTH_AUDIENCE", &cfg.Auth.OAuth.Audience)
	overrideCSV("WORKSPACE_MCP_OAUTH_ALLOWED_SUBJECTS", &cfg.Auth.OAuth.AllowedSubjects)
	overrideCSV("WORKSPACE_MCP_OAUTH_ALLOWED_EMAILS", &cfg.Auth.OAuth.AllowedEmails)
	overrideCSV("WORKSPACE_MCP_OAUTH_SCOPES_SUPPORTED", &cfg.Auth.OAuth.ScopesSupported)
	overrideString("WORKSPACE_MCP_OAUTH_CLIENT_ID", &cfg.Auth.OAuth.Builtin.ClientID)
	overrideString("WORKSPACE_MCP_OAUTH_CLIENT_SECRET_ENV", &cfg.Auth.OAuth.Builtin.ClientSecretEnv)
	overrideString("WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD_ENV", &cfg.Auth.OAuth.Builtin.AdminPasswordEnv)
	overrideString("WORKSPACE_MCP_OAUTH_SIGNING_SECRET_ENV", &cfg.Auth.OAuth.Builtin.SigningSecretEnv)
	overrideCSV("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URIS", &cfg.Auth.OAuth.Builtin.AllowedRedirectURIs)
	overrideCSV("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URI_PREFIXES", &cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes)
	if err := overrideDuration("WORKSPACE_MCP_OAUTH_ACCESS_TOKEN_TTL", &cfg.Auth.OAuth.Builtin.AccessTokenTTL); err != nil {
		return err
	}
	if err := overrideDuration("WORKSPACE_MCP_OAUTH_REFRESH_TOKEN_TTL", &cfg.Auth.OAuth.Builtin.RefreshTokenTTL); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_OAUTH_STATE_FILE", &cfg.Auth.OAuth.Builtin.StateFile)
	return nil
}

func applyRuntimeExecCredentialsEnvOverrides(cfg *Config) error {
	overrideString("WORKSPACE_MCP_DEFAULT_RUNTIME_MODE", &cfg.Runtime.DefaultMode)
	if err := overrideDuration("WORKSPACE_MCP_DEVCONTAINER_IDLE_TTL", &cfg.Runtime.DevContainerIdleTTL); err != nil {
		return err
	}
	if err := overrideInt("WORKSPACE_MCP_MAX_RETAINED_BG_TASKS", &cfg.Execution.MaxRetainedBGTasks); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_CONTROL_CLI_POLICY_MODE", &cfg.Execution.ControlCLI.PolicyMode)
	overrideNonEmptyCSV("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_CLIS", &cfg.Execution.ControlCLI.AllowedCLIs)
	overrideCSV("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_GIT_SUBCOMMANDS", &cfg.Execution.ControlCLI.AllowedGitSubcommands)
	overrideCSV("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_GH_SUBCOMMANDS", &cfg.Execution.ControlCLI.AllowedGHSubcommands)
	overrideCSV("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_TEA_SUBCOMMANDS", &cfg.Execution.ControlCLI.AllowedTeaSubcommands)
	overrideCSV("WORKSPACE_MCP_CONTROL_CLI_EXTRA_DENIED_GIT_FLAGS", &cfg.Execution.ControlCLI.ExtraDeniedGitFlags)
	overrideCSV("WORKSPACE_MCP_CONTROL_CLI_EXTRA_DENIED_GIT_SUBCOMMANDS", &cfg.Execution.ControlCLI.ExtraDeniedGitSubcommands)
	overrideString("WORKSPACE_MCP_SANDBOX_MODE", &cfg.Execution.Sandbox.Mode)
	overrideCSV("WORKSPACE_MCP_SANDBOX_EXTRA_RO_PATHS", &cfg.Execution.Sandbox.ExtraROPaths)
	overrideCSV("WORKSPACE_MCP_SANDBOX_EXTRA_RW_PATHS", &cfg.Execution.Sandbox.ExtraRWPaths)
	if err := overrideBool("WORKSPACE_MCP_SANDBOX_BLOCK_TCP", &cfg.Execution.Sandbox.BlockTCP); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_GIT_USER_NAME", &cfg.Credentials.Git.UserName)
	overrideString("WORKSPACE_MCP_GIT_USER_EMAIL", &cfg.Credentials.Git.UserEmail)
	overrideString("WORKSPACE_MCP_GIT_SSH_KEY_PATH", &cfg.Credentials.Git.SSHKeyPath)
	overrideString("WORKSPACE_MCP_GIT_SSH_KNOWN_HOSTS_PATH", &cfg.Credentials.Git.SSHKnownHostsPath)
	overrideString("WORKSPACE_MCP_GIT_SSH_STRICT_HOST_KEY_CHECKING", &cfg.Credentials.Git.SSHStrictHostKeyChecking)
	overrideString("WORKSPACE_MCP_GITHUB_TOKEN_ENV", &cfg.Credentials.GitHub.TokenEnv)
	overrideString("WORKSPACE_MCP_GITHUB_HOST", &cfg.Credentials.GitHub.Host)
	return nil
}

func applySubagentEnvOverrides(cfg *Config) error {
	if err := overrideBool("WORKSPACE_MCP_SUBAGENT_ENABLED", &cfg.Subagent.Enabled); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_SUBAGENT_BACKEND", &cfg.Subagent.Backend)
	overrideString("WORKSPACE_MCP_SUBAGENT_RUNTIME", &cfg.Subagent.Runtime)
	overrideString("WORKSPACE_MCP_SUBAGENT_DOCKER_IMAGE", &cfg.Subagent.DockerImage)
	overrideString("WORKSPACE_MCP_SUBAGENT_DOCKER_BINARY", &cfg.Subagent.DockerBinary)
	overrideString("WORKSPACE_MCP_SUBAGENT_CONTAINER_NAME_PREFIX", &cfg.Subagent.Container.NamePrefix)
	if err := overrideInt("WORKSPACE_MCP_SUBAGENT_CONTAINER_PIDS_LIMIT", &cfg.Subagent.Container.PidsLimit); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_SUBAGENT_CONTAINER_MEMORY", &cfg.Subagent.Container.Memory)
	overrideString("WORKSPACE_MCP_SUBAGENT_CONTAINER_CPUS", &cfg.Subagent.Container.CPUs)
	overrideString("WORKSPACE_MCP_SUBAGENT_BINARY", &cfg.Subagent.Binary)
	overrideString("WORKSPACE_MCP_SUBAGENT_MODEL", &cfg.Subagent.Model)
	overrideString("WORKSPACE_MCP_SUBAGENT_LLM_PROVIDER", &cfg.Subagent.LLMProvider)
	overrideString("WORKSPACE_MCP_SUBAGENT_REVIEW_MODEL", &cfg.Subagent.ReviewModel)
	overrideString("WORKSPACE_MCP_SUBAGENT_REVIEW_LLM_PROVIDER", &cfg.Subagent.ReviewLLMProvider)
	overrideCSV("WORKSPACE_MCP_SUBAGENT_API_KEY_ENVS", &cfg.Subagent.APIKeyEnvs)
	overrideString("WORKSPACE_MCP_SUBAGENT_SESSION_DIR", &cfg.Subagent.SessionDir)
	if err := overrideDuration("WORKSPACE_MCP_SUBAGENT_DEFAULT_TIMEOUT", &cfg.Subagent.DefaultTimeout); err != nil {
		return err
	}
	if err := overrideDuration("WORKSPACE_MCP_SUBAGENT_MAX_TIMEOUT", &cfg.Subagent.MaxTimeout); err != nil {
		return err
	}
	if err := overrideDuration("WORKSPACE_MCP_SUBAGENT_IDLE_TTL", &cfg.Subagent.IdleTTL); err != nil {
		return err
	}
	if err := overrideBool("WORKSPACE_MCP_SUBAGENT_REVIEW_ENABLED", &cfg.Subagent.ReviewEnabled); err != nil {
		return err
	}
	if err := overrideBool("WORKSPACE_MCP_SUBAGENT_DISPATCH_ENABLED", &cfg.Subagent.DispatchEnabled); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_SUBAGENT_DISPATCH_EXEC_MODE_PREFER", &cfg.Subagent.DispatchExecModePrefer)
	if err := overrideInt("WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES", &cfg.Subagent.ReviewMaxDiffBytes); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_SUBAGENT_REVIEW_PROMPT", &cfg.Subagent.ReviewPrompt)
	overrideString("WORKSPACE_MCP_SUBAGENT_REVIEW_PROMPT_FILE", &cfg.Subagent.ReviewPromptFile)
	overrideString("WORKSPACE_MCP_SUBAGENT_FULL_REVIEW_PROMPT", &cfg.Subagent.FullReviewPrompt)
	overrideString("WORKSPACE_MCP_SUBAGENT_FULL_REVIEW_PROMPT_FILE", &cfg.Subagent.FullReviewPromptFile)
	if err := overrideBool("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_ENABLED", &cfg.Subagent.ReviewHTTP.Enabled); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_PATH", &cfg.Subagent.ReviewHTTP.Path)
	overrideString("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_BEARER_TOKEN_ENV", &cfg.Subagent.ReviewHTTP.BearerTokenEnv)
	if err := overrideInt("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_MAX_CONCURRENT", &cfg.Subagent.ReviewHTTP.MaxConcurrent); err != nil {
		return err
	}
	return overrideInt("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_RATE_LIMIT_PER_MIN", &cfg.Subagent.ReviewHTTP.RateLimitPerMin)
}

func applyLoggingNotifyEnvOverrides(cfg *Config) error {
	overrideString("WORKSPACE_MCP_TASK_LOG_DIR", &cfg.Logging.TaskLogDir)
	if err := overrideDuration("WORKSPACE_MCP_TASK_LOG_RETENTION", &cfg.Logging.TaskLogRetention); err != nil {
		return err
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS")); v != "" {
		//Why: Allow explicit "none" sentinel so env-only deployments can clear default always_notify_kinds.
		if strings.EqualFold(v, "none") {
			cfg.Notifications.AlwaysNotifyKinds = []string{}
		} else if kinds := splitCSV(v); len(kinds) > 0 {
			cfg.Notifications.AlwaysNotifyKinds = kinds
		}
	}
	if err := overrideDuration("WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION", &cfg.Notifications.MinBGDuration); err != nil {
		return err
	}
	if err := overrideBool("WORKSPACE_MCP_EMAIL_ENABLED", &cfg.Notifications.Email.Enabled); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_SMTP_HOST", &cfg.Notifications.Email.SMTPHost)
	if err := overrideInt("WORKSPACE_MCP_SMTP_PORT", &cfg.Notifications.Email.SMTPPort); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_SMTP_USERNAME", &cfg.Notifications.Email.Username)
	overrideString("WORKSPACE_MCP_SMTP_PASSWORD_ENV", &cfg.Notifications.Email.PasswordEnv)
	if err := overrideBool("WORKSPACE_MCP_SMTP_USE_IMPLICIT_TLS", &cfg.Notifications.Email.UseImplicitTLS); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_EMAIL_FROM", &cfg.Notifications.Email.From)
	overrideNonEmptyCSV("WORKSPACE_MCP_EMAIL_TO", &cfg.Notifications.Email.To)
	overrideString("WORKSPACE_MCP_EMAIL_SUBJECT_PREFIX", &cfg.Notifications.Email.SubjectPrefix)
	overrideNonEmptyCSV("WORKSPACE_MCP_EMAIL_ON_STATUSES", &cfg.Notifications.Email.OnStatuses)
	if err := overrideDuration("WORKSPACE_MCP_EMAIL_SEND_TIMEOUT", &cfg.Notifications.Email.SendTimeout); err != nil {
		return err
	}
	if err := overrideBool("WORKSPACE_MCP_WEBHOOK_ENABLED", &cfg.Notifications.Webhook.Enabled); err != nil {
		return err
	}
	overrideString("WORKSPACE_MCP_WEBHOOK_URL", &cfg.Notifications.Webhook.URL)
	overrideString("WORKSPACE_MCP_WEBHOOK_BEARER_TOKEN_ENV", &cfg.Notifications.Webhook.BearerTokenEnv)
	overrideString("WORKSPACE_MCP_WEBHOOK_SECRET_ENV", &cfg.Notifications.Webhook.SecretEnv)
	overrideNonEmptyCSV("WORKSPACE_MCP_WEBHOOK_ON_STATUSES", &cfg.Notifications.Webhook.OnStatuses)
	return overrideDuration("WORKSPACE_MCP_WEBHOOK_TIMEOUT", &cfg.Notifications.Webhook.Timeout)
}

func overrideString(envKey string, dst *string) {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		*dst = v
	}
}

func overrideCSV(envKey string, dst *[]string) {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		*dst = splitCSV(v)
	}
}

func overrideNonEmptyCSV(envKey string, dst *[]string) {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		if items := splitCSV(v); len(items) > 0 {
			*dst = items
		}
	}
}

func overrideBool(envKey string, dst *bool) error {
	v := strings.TrimSpace(os.Getenv(envKey))
	if v == "" {
		return nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
	}
	*dst = b
	return nil
}

func overrideInt(envKey string, dst *int) error {
	v := strings.TrimSpace(os.Getenv(envKey))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
	}
	*dst = n
	return nil
}

func overrideInt64(envKey string, dst *int64) error {
	v := strings.TrimSpace(os.Getenv(envKey))
	if v == "" {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
	}
	*dst = n
	return nil
}

func overrideDuration(envKey string, dst *Duration) error {
	v := strings.TrimSpace(os.Getenv(envKey))
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
	}
	*dst = Duration{Duration: d}
	return nil
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

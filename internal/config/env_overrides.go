package config

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// EnvLookup resolves an environment variable by key (compatible with os.LookupEnv).
type EnvLookup func(string) (string, bool)

// ApplyEnv applies supported WORKSPACE_MCP_* environment variable overrides onto cfg.
// When lookup is nil, os.LookupEnv is used.
func ApplyEnv(cfg *Config, lookup EnvLookup) error {
	if cfg == nil {
		return fmt.Errorf("config cannot be nil")
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	steps := []func(*Config, EnvLookup) error{
		applyServerWorkspaceEnvOverrides,
		applyAssetsPreviewEnvOverrides,
		applyAuthEnvOverrides,
		applyRuntimeExecCredentialsEnvOverrides,
		applySubagentEnvOverrides,
		applyBlenderComfyUIEnvOverrides,
		applyLoggingNotifyEnvOverrides,
	}
	for _, step := range steps {
		if err := step(cfg, lookup); err != nil {
			return err
		}
	}
	return nil
}

func envTrimmed(lookup EnvLookup, key string) string {
	v, ok := lookup(key)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func applyServerWorkspaceEnvOverrides(cfg *Config, lookup EnvLookup) error {
	overrideString(lookup, "WORKSPACE_MCP_LISTEN_ADDR", &cfg.Server.ListenAddr)
	if err := overrideBool(lookup, "WORKSPACE_MCP_TASKS_UI_ENABLED", &cfg.Server.TasksUIEnabled); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_TASKS_PATH", &cfg.Server.TasksPath)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_BG_TASK_RETENTION", &cfg.Execution.BGTaskRetention); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_ALLOWED_HOSTS", &cfg.Server.AllowedHosts); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_TRUSTED_PROXIES", &cfg.Server.TrustedProxies); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_CLIENT_IP_HEADER", &cfg.Server.ClientIPHeader)
	overrideString(lookup, "WORKSPACE_MCP_INTERNAL_LISTEN_ADDR", &cfg.Server.InternalListener.ListenAddr)
	overrideString(lookup, "WORKSPACE_MCP_INTERNAL_AUTH_MODE", &cfg.Server.InternalListener.AuthMode)
	overrideString(lookup, "WORKSPACE_MCP_INTERNAL_BEARER_TOKEN_ENV", &cfg.Server.InternalListener.BearerTokenEnv)
	overrideString(lookup, "WORKSPACE_MCP_INTERNAL_CLIENT_ID", &cfg.Server.InternalListener.ClientID)
	if err := overrideCSV(lookup, "WORKSPACE_MCP_INTERNAL_ALLOWED_HOSTS", &cfg.Server.InternalListener.AllowedHosts); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_INTERNAL_ALLOWED_ORIGINS", &cfg.Server.InternalListener.AllowedOrigins); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_INTERNAL_ALLOW_WILDCARD_BIND", &cfg.Server.InternalListener.AllowWildcardBind); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_WORKSPACE_ROOT", &cfg.Workspace.Root)
	overrideString(lookup, "WORKSPACE_MCP_EDIT_TOOL_MODE", &cfg.Workspace.EditToolMode)
	if err := overrideCSV(lookup, "WORKSPACE_MCP_ALLOWED_CLONE_HOSTS", &cfg.Workspace.AllowedCloneHosts); err != nil {
		return err
	}
	if v := envTrimmed(lookup, "WORKSPACE_MCP_HOST_ALIASES"); v != "" {
		if cfg.Workspace.HostAliases == nil {
			cfg.Workspace.HostAliases = map[string]string{}
		}
		pairs, err := splitCSV(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_HOST_ALIASES=%q: %w", v, err)
		}
		for _, pair := range pairs {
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

func applyAssetsPreviewEnvOverrides(cfg *Config, lookup EnvLookup) error {
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_INBOX_DIR", &cfg.Sideload.Assets.InboxDir)
	if err := overrideInt64(lookup, "WORKSPACE_MCP_ASSETS_MAX_IMPORT_BYTES", &cfg.Sideload.Assets.MaxImportBytes); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_SYNC_URL", &cfg.Sideload.Assets.SyncURL)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_SYNC_STATUS_URL", &cfg.Sideload.Assets.SyncStatusURL)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_SYNC_PAYLOAD", &cfg.Sideload.Assets.SyncPayload)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_SYNC_BASIC_AUTH_USER", &cfg.Sideload.Assets.SyncBasicAuthUser)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_SYNC_BASIC_AUTH_PASSWORD_ENV", &cfg.Sideload.Assets.SyncBasicAuthPassEnv)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_SYNC_BEARER_TOKEN_ENV", &cfg.Sideload.Assets.SyncBearerTokenEnv)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_ASSETS_SYNC_TIMEOUT", &cfg.Sideload.Assets.SyncTimeout); err != nil {
		return err
	}

	overrideString(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_DIR", &cfg.Sideload.Assets.OutboxDir)
	if err := overrideInt64(lookup, "WORKSPACE_MCP_ASSETS_MAX_EXPORT_BYTES", &cfg.Sideload.Assets.MaxExportBytes); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_URL", &cfg.Sideload.Assets.OutboxSyncURL)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_STATUS_URL", &cfg.Sideload.Assets.OutboxSyncStatusURL)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_PAYLOAD", &cfg.Sideload.Assets.OutboxSyncPayload)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_USER", &cfg.Sideload.Assets.OutboxSyncBasicAuthUser)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_PASSWORD_ENV", &cfg.Sideload.Assets.OutboxSyncBasicAuthPassEnv)
	overrideString(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BEARER_TOKEN_ENV", &cfg.Sideload.Assets.OutboxSyncBearerTokenEnv)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_TIMEOUT", &cfg.Sideload.Assets.OutboxSyncTimeout); err != nil {
		return err
	}

	overrideString(lookup, "WORKSPACE_MCP_PREVIEW_REDIS_URL", &cfg.Preview.RedisURL)
	overrideString(lookup, "WORKSPACE_MCP_PREVIEW_REDIS_PASSWORD_ENV", &cfg.Preview.RedisPasswordEnv)
	overrideString(lookup, "WORKSPACE_MCP_PREVIEW_KEY_PREFIX", &cfg.Preview.KeyPrefix)
	overrideString(lookup, "WORKSPACE_MCP_PREVIEW_PUBLIC_URL", &cfg.Preview.PublicURL)
	overrideString(lookup, "WORKSPACE_MCP_PREVIEW_SIGNING_SECRET_ENV", &cfg.Preview.SigningSecretEnv)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_PREVIEW_DEFAULT_TTL", &cfg.Preview.DefaultTTL); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_PREVIEW_MAX_TTL", &cfg.Preview.MaxTTL); err != nil {
		return err
	}
	if err := overrideInt64(lookup, "WORKSPACE_MCP_PREVIEW_MAX_FILE_BYTES", &cfg.Preview.MaxFileBytes); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_PREVIEW_DIAL_TIMEOUT", &cfg.Preview.DialTimeout); err != nil {
		return err
	}
	return overrideDuration(lookup, "WORKSPACE_MCP_PREVIEW_IO_TIMEOUT", &cfg.Preview.IOTimeout)
}

func applyAuthEnvOverrides(cfg *Config, lookup EnvLookup) error {
	if err := overrideBool(lookup, "WORKSPACE_MCP_LOCAL_DEV_BYPASS", &cfg.Auth.LocalDevBypass); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_AUTH_PUBLIC_ORIGIN", &cfg.Auth.PublicOrigin)
	overrideString(lookup, "WORKSPACE_MCP_CF_TEAM_DOMAIN", &cfg.Auth.CloudflareAccess.TeamDomain)
	overrideString(lookup, "WORKSPACE_MCP_CF_AUDIENCE", &cfg.Auth.CloudflareAccess.Audience)
	if err := overrideBool(lookup, "WORKSPACE_MCP_AUTH_CF_ALLOW_SERVICE_TOKEN_CSRF_BYPASS", &cfg.Auth.CloudflareAccess.AllowServiceTokenCSRFBypass); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_AUTH_CF_ALLOWED_SERVICE_TOKEN_IDS", &cfg.Auth.CloudflareAccess.AllowedServiceTokenIDs); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_AUTH_MODE", &cfg.Auth.Mode)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_PROVIDER", &cfg.Auth.OAuth.Provider)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_PUBLIC_URL", &cfg.Auth.OAuth.PublicURL)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_ISSUER", &cfg.Auth.OAuth.Issuer)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_JWKS_URL", &cfg.Auth.OAuth.JWKSURL)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_USERINFO_URL", &cfg.Auth.OAuth.UserInfoURL)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_TOKENINFO_URL", &cfg.Auth.OAuth.TokenInfoURL)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_OPAQUE_TOKEN_MODE", &cfg.Auth.OAuth.OpaqueTokenMode)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_OAUTH_OPAQUE_CACHE_TTL", &cfg.Auth.OAuth.OpaqueCacheTTL); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_AUDIENCE", &cfg.Auth.OAuth.Audience)
	if err := overrideCSV(lookup, "WORKSPACE_MCP_OAUTH_ALLOWED_SUBJECTS", &cfg.Auth.OAuth.AllowedSubjects); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_OAUTH_ALLOWED_EMAILS", &cfg.Auth.OAuth.AllowedEmails); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_OAUTH_SCOPES_SUPPORTED", &cfg.Auth.OAuth.ScopesSupported); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_CLIENT_ID", &cfg.Auth.OAuth.Builtin.ClientID)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_CLIENT_SECRET_ENV", &cfg.Auth.OAuth.Builtin.ClientSecretEnv)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD_ENV", &cfg.Auth.OAuth.Builtin.AdminPasswordEnv)
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_SIGNING_SECRET_ENV", &cfg.Auth.OAuth.Builtin.SigningSecretEnv)
	if err := overrideCSV(lookup, "WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URIS", &cfg.Auth.OAuth.Builtin.AllowedRedirectURIs); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URI_PREFIXES", &cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_OAUTH_ACCESS_TOKEN_TTL", &cfg.Auth.OAuth.Builtin.AccessTokenTTL); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_OAUTH_REFRESH_TOKEN_TTL", &cfg.Auth.OAuth.Builtin.RefreshTokenTTL); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_OAUTH_STATE_FILE", &cfg.Auth.OAuth.Builtin.StateFile)
	return nil
}

func applyRuntimeExecCredentialsEnvOverrides(cfg *Config, lookup EnvLookup) error {
	overrideString(lookup, "WORKSPACE_MCP_DEFAULT_RUNTIME_MODE", &cfg.Runtime.DefaultMode)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_DEVCONTAINER_IDLE_TTL", &cfg.Runtime.DevContainerIdleTTL); err != nil {
		return err
	}
	if err := overrideInt(lookup, "WORKSPACE_MCP_MAX_RETAINED_BG_TASKS", &cfg.Execution.MaxRetainedBGTasks); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_CONTROL_CLI_POLICY_MODE", &cfg.Execution.ControlCLI.PolicyMode)
	if err := overrideNonEmptyCSV(lookup, "WORKSPACE_MCP_CONTROL_CLI_ALLOWED_CLIS", &cfg.Execution.ControlCLI.AllowedCLIs); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_CONTROL_CLI_ALLOWED_GIT_SUBCOMMANDS", &cfg.Execution.ControlCLI.AllowedGitSubcommands); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_CONTROL_CLI_ALLOWED_GH_SUBCOMMANDS", &cfg.Execution.ControlCLI.AllowedGHSubcommands); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_CONTROL_CLI_ALLOWED_TEA_SUBCOMMANDS", &cfg.Execution.ControlCLI.AllowedTeaSubcommands); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_CONTROL_CLI_EXTRA_DENIED_GIT_FLAGS", &cfg.Execution.ControlCLI.ExtraDeniedGitFlags); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_CONTROL_CLI_EXTRA_DENIED_GIT_SUBCOMMANDS", &cfg.Execution.ControlCLI.ExtraDeniedGitSubcommands); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_WORKFLOW_GUIDANCE_ENABLED", &cfg.Execution.WorkflowGuidance.Enabled); err != nil {
		return err
	}
	if err := overrideInt(lookup, "WORKSPACE_MCP_WORKFLOW_GUIDANCE_REVIEW_LESSON_REMINDER_INTERVAL", &cfg.Execution.WorkflowGuidance.ReviewLessonReminderInterval); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SANDBOX_MODE", &cfg.Execution.Sandbox.Mode)
	if err := overrideCSV(lookup, "WORKSPACE_MCP_SANDBOX_EXTRA_RO_PATHS", &cfg.Execution.Sandbox.ExtraROPaths); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_SANDBOX_EXTRA_RW_PATHS", &cfg.Execution.Sandbox.ExtraRWPaths); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_SANDBOX_BLOCK_TCP", &cfg.Execution.Sandbox.BlockTCP); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_GIT_USER_NAME", &cfg.Credentials.Git.UserName)
	overrideString(lookup, "WORKSPACE_MCP_GIT_USER_EMAIL", &cfg.Credentials.Git.UserEmail)
	overrideString(lookup, "WORKSPACE_MCP_GIT_SSH_KEY_PATH", &cfg.Credentials.Git.SSHKeyPath)
	overrideString(lookup, "WORKSPACE_MCP_GIT_SSH_KNOWN_HOSTS_PATH", &cfg.Credentials.Git.SSHKnownHostsPath)
	overrideString(lookup, "WORKSPACE_MCP_GIT_SSH_STRICT_HOST_KEY_CHECKING", &cfg.Credentials.Git.SSHStrictHostKeyChecking)
	overrideString(lookup, "WORKSPACE_MCP_GITHUB_TOKEN_ENV", &cfg.Credentials.GitHub.TokenEnv)
	overrideString(lookup, "WORKSPACE_MCP_GITHUB_HOST", &cfg.Credentials.GitHub.Host)
	return nil
}

func applySubagentEnvOverrides(cfg *Config, lookup EnvLookup) error {
	s := &cfg.Sideload.Subagent
	if err := overrideBool(lookup, "WORKSPACE_MCP_SUBAGENT_ENABLED", &s.Enabled); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_BACKEND", &s.Backend)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_RUNTIME", &s.Runtime)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_DOCKER_IMAGE", &s.DockerImage)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_DOCKER_BINARY", &s.DockerBinary)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_CONTAINER_NAME_PREFIX", &s.Container.NamePrefix)
	if err := overrideInt(lookup, "WORKSPACE_MCP_SUBAGENT_CONTAINER_PIDS_LIMIT", &s.Container.PidsLimit); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_CONTAINER_MEMORY", &s.Container.Memory)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_CONTAINER_CPUS", &s.Container.CPUs)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_BINARY", &s.Binary)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_MODEL", &s.Model)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_LLM_PROVIDER", &s.LLMProvider)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_MODEL", &s.ReviewModel)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_LLM_PROVIDER", &s.ReviewLLMProvider)
	if err := overrideCSV(lookup, "WORKSPACE_MCP_SUBAGENT_API_KEY_ENVS", &s.APIKeyEnvs); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_SESSION_DIR", &s.SessionDir)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_SUBAGENT_DEFAULT_TIMEOUT", &s.DefaultTimeout); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_SUBAGENT_MAX_TIMEOUT", &s.MaxTimeout); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_SUBAGENT_IDLE_TTL", &s.IdleTTL); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_ENABLED", &s.ReviewEnabled); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_SUBAGENT_DISPATCH_ENABLED", &s.DispatchEnabled); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_DISPATCH_EXEC_MODE_PREFER", &s.DispatchExecModePrefer)
	if err := overrideInt(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES", &s.ReviewMaxDiffBytes); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_PROMPT", &s.ReviewPrompt)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_PROMPT_FILE", &s.ReviewPromptFile)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_FULL_REVIEW_PROMPT", &s.FullReviewPrompt)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_FULL_REVIEW_PROMPT_FILE", &s.FullReviewPromptFile)
	if err := overrideBool(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_ENABLED", &s.ReviewHTTP.Enabled); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_PATH", &s.ReviewHTTP.Path)
	overrideString(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_BEARER_TOKEN_ENV", &s.ReviewHTTP.BearerTokenEnv)
	if err := overrideInt(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_MAX_CONCURRENT", &s.ReviewHTTP.MaxConcurrent); err != nil {
		return err
	}
	return overrideInt(lookup, "WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_RATE_LIMIT_PER_MIN", &s.ReviewHTTP.RateLimitPerMin)
}

func applyBlenderComfyUIEnvOverrides(cfg *Config, lookup EnvLookup) error {
	b := &cfg.Sideload.Blender
	overrideString(lookup, "WORKSPACE_MCP_BLENDER_ENDPOINT", &b.Endpoint)
	overrideString(lookup, "WORKSPACE_MCP_BLENDER_BINARY", &b.Binary)
	overrideString(lookup, "WORKSPACE_MCP_BLENDER_AUTH_HEADER", &b.AuthHeader)
	overrideString(lookup, "WORKSPACE_MCP_BLENDER_AUTH_TOKEN_ENV", &b.AuthTokenEnv)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_BLENDER_TIMEOUT", &b.Timeout); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_BLENDER_QUEUE_WAIT_TIMEOUT", &b.QueueWaitTimeout); err != nil {
		return err
	}
	if err := overrideInt(lookup, "WORKSPACE_MCP_BLENDER_MAX_QUEUE_DEPTH", &b.MaxQueueDepth); err != nil {
		return err
	}
	if err := overrideInt64(lookup, "WORKSPACE_MCP_BLENDER_MAX_INPUT_BYTES", &b.MaxInputBytes); err != nil {
		return err
	}
	if err := overrideInt64(lookup, "WORKSPACE_MCP_BLENDER_MAX_OUTPUT_BYTES", &b.MaxOutputBytes); err != nil {
		return err
	}
	if err := overrideInt(lookup, "WORKSPACE_MCP_BLENDER_MAX_ARTIFACTS", &b.MaxArtifacts); err != nil {
		return err
	}
	if err := overrideInt64(lookup, "WORKSPACE_MCP_BLENDER_MAX_TOTAL_OUTPUT_BYTES", &b.MaxTotalOutputBytes); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_BLENDER_ALLOW_REDIRECTS", &b.AllowRedirects); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_BLENDER_ALLOW_PRIVATE_DNS", &b.AllowPrivateDNS); err != nil {
		return err
	}
	if err := overrideCSV(lookup, "WORKSPACE_MCP_BLENDER_ALLOWED_ENV", &b.AllowedEnv); err != nil {
		return err
	}

	c := &cfg.Sideload.ComfyUI
	overrideString(lookup, "WORKSPACE_MCP_COMFYUI_URL", &c.URL)
	overrideString(lookup, "WORKSPACE_MCP_COMFYUI_WORKFLOWS_DIR", &c.WorkflowsDir)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_COMFYUI_TIMEOUT", &c.Timeout); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_COMFYUI_POLL_INTERVAL", &c.PollInterval); err != nil {
		return err
	}
	if err := overrideInt(lookup, "WORKSPACE_MCP_COMFYUI_MAX_CONCURRENT", &c.MaxConcurrent); err != nil {
		return err
	}
	if err := overrideInt64(lookup, "WORKSPACE_MCP_COMFYUI_MAX_ARTIFACT_BYTES", &c.MaxArtifactBytes); err != nil {
		return err
	}
	if err := overrideInt(lookup, "WORKSPACE_MCP_COMFYUI_MAX_ARTIFACTS", &c.MaxArtifacts); err != nil {
		return err
	}
	if err := overrideInt64(lookup, "WORKSPACE_MCP_COMFYUI_MAX_TOTAL_ARTIFACT_BYTES", &c.MaxTotalArtifactBytes); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_COMFYUI_ALLOW_REDIRECTS", &c.AllowRedirects); err != nil {
		return err
	}
	return overrideBool(lookup, "WORKSPACE_MCP_COMFYUI_ALLOW_PRIVATE_DNS", &c.AllowPrivateDNS)
}

func applyLoggingNotifyEnvOverrides(cfg *Config, lookup EnvLookup) error {
	overrideString(lookup, "WORKSPACE_MCP_TASK_LOG_DIR", &cfg.Logging.TaskLogDir)
	if err := overrideDuration(lookup, "WORKSPACE_MCP_TASK_LOG_RETENTION", &cfg.Logging.TaskLogRetention); err != nil {
		return err
	}
	if v := envTrimmed(lookup, "WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS"); v != "" {
		//Why: Allow explicit "none" sentinel so env-only deployments can clear default always_notify_kinds.
		if strings.EqualFold(v, "none") {
			cfg.Notifications.AlwaysNotifyKinds = []string{}
		} else {
			kinds, err := splitCSV(v)
			if err != nil {
				return fmt.Errorf("invalid WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS=%q: %w", v, err)
			}
			if len(kinds) > 0 {
				cfg.Notifications.AlwaysNotifyKinds = kinds
			}
		}
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION", &cfg.Notifications.MinBGDuration); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_EMAIL_ENABLED", &cfg.Notifications.Email.Enabled); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SMTP_HOST", &cfg.Notifications.Email.SMTPHost)
	if err := overrideInt(lookup, "WORKSPACE_MCP_SMTP_PORT", &cfg.Notifications.Email.SMTPPort); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_SMTP_USERNAME", &cfg.Notifications.Email.Username)
	overrideString(lookup, "WORKSPACE_MCP_SMTP_PASSWORD_ENV", &cfg.Notifications.Email.PasswordEnv)
	if err := overrideBool(lookup, "WORKSPACE_MCP_SMTP_USE_IMPLICIT_TLS", &cfg.Notifications.Email.UseImplicitTLS); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_EMAIL_FROM", &cfg.Notifications.Email.From)
	if err := overrideNonEmptyCSV(lookup, "WORKSPACE_MCP_EMAIL_TO", &cfg.Notifications.Email.To); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_EMAIL_SUBJECT_PREFIX", &cfg.Notifications.Email.SubjectPrefix)
	if err := overrideNonEmptyCSV(lookup, "WORKSPACE_MCP_EMAIL_ON_STATUSES", &cfg.Notifications.Email.OnStatuses); err != nil {
		return err
	}
	if err := overrideDuration(lookup, "WORKSPACE_MCP_EMAIL_SEND_TIMEOUT", &cfg.Notifications.Email.SendTimeout); err != nil {
		return err
	}
	if err := overrideBool(lookup, "WORKSPACE_MCP_WEBHOOK_ENABLED", &cfg.Notifications.Webhook.Enabled); err != nil {
		return err
	}
	overrideString(lookup, "WORKSPACE_MCP_WEBHOOK_URL", &cfg.Notifications.Webhook.URL)
	overrideString(lookup, "WORKSPACE_MCP_WEBHOOK_BEARER_TOKEN_ENV", &cfg.Notifications.Webhook.BearerTokenEnv)
	overrideString(lookup, "WORKSPACE_MCP_WEBHOOK_SECRET_ENV", &cfg.Notifications.Webhook.SecretEnv)
	if err := overrideNonEmptyCSV(lookup, "WORKSPACE_MCP_WEBHOOK_ON_STATUSES", &cfg.Notifications.Webhook.OnStatuses); err != nil {
		return err
	}
	return overrideDuration(lookup, "WORKSPACE_MCP_WEBHOOK_TIMEOUT", &cfg.Notifications.Webhook.Timeout)
}

func overrideString(lookup EnvLookup, envKey string, dst *string) {
	if v := envTrimmed(lookup, envKey); v != "" {
		*dst = v
	}
}

func overrideCSV(lookup EnvLookup, envKey string, dst *[]string) error {
	v := envTrimmed(lookup, envKey)
	if v == "" {
		return nil
	}
	items, err := splitCSV(v)
	if err != nil {
		return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
	}
	*dst = items
	return nil
}

func overrideNonEmptyCSV(lookup EnvLookup, envKey string, dst *[]string) error {
	v := envTrimmed(lookup, envKey)
	if v == "" {
		return nil
	}
	items, err := splitCSV(v)
	if err != nil {
		return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
	}
	if len(items) > 0 {
		*dst = items
	}
	return nil
}

func overrideBool(lookup EnvLookup, envKey string, dst *bool) error {
	v := envTrimmed(lookup, envKey)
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

func overrideInt(lookup EnvLookup, envKey string, dst *int) error {
	v := envTrimmed(lookup, envKey)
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

func overrideInt64(lookup EnvLookup, envKey string, dst *int64) error {
	v := envTrimmed(lookup, envKey)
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

func overrideDuration(lookup EnvLookup, envKey string, dst *Duration) error {
	v := envTrimmed(lookup, envKey)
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

func splitCSV(v string) ([]string, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	if strings.ContainsAny(v, "\r\n") {
		//Why: Reject any CR/LF (including inside quoted CSV fields) so single-line env lists
		// fail closed and never propagate embedded newlines into allowlists or paths.
		return nil, fmt.Errorf("multi-line CSV values are not allowed")
	}
	r := csv.NewReader(strings.NewReader(v))
	r.TrimLeadingSpace = true
	fields, err := r.Read()
	if err != nil {
		//Why: Fail closed on malformed CSV quotes instead of silently clearing security allowlists.
		return nil, err
	}
	if extra, extraErr := r.Read(); extraErr != io.EOF {
		if extraErr != nil {
			return nil, extraErr
		}
		//Why: Reject multi-line CSV values so trailing records are never silently dropped.
		return nil, fmt.Errorf("unexpected multi-line CSV value (%d extra fields)", len(extra))
	}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

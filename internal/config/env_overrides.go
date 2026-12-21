package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func applyEnvOverrides(cfg *Config) error {
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_LISTEN_ADDR")); v != "" {
		cfg.Server.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_TASKS_UI_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_TASKS_UI_ENABLED=%q: %w", v, err)
		}
		cfg.Server.TasksUIEnabled = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_TASKS_PATH")); v != "" {
		cfg.Server.TasksPath = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_BG_TASK_RETENTION")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_BG_TASK_RETENTION=%q: %w", v, err)
		}
		cfg.Execution.BGTaskRetention = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ALLOWED_HOSTS")); v != "" {
		cfg.Server.AllowedHosts = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_TRUSTED_PROXIES")); v != "" {
		cfg.Server.TrustedProxies = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CLIENT_IP_HEADER")); v != "" {
		cfg.Server.ClientIPHeader = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_WORKSPACE_ROOT")); v != "" {
		cfg.Workspace.Root = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ALLOWED_CLONE_HOSTS")); v != "" {
		cfg.Workspace.AllowedCloneHosts = splitCSV(v)
	}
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
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_INBOX_DIR")); v != "" {
		cfg.Assets.InboxDir = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_MAX_IMPORT_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_ASSETS_MAX_IMPORT_BYTES=%q: %w", v, err)
		}
		cfg.Assets.MaxImportBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_SYNC_URL")); v != "" {
		cfg.Assets.SyncURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_SYNC_STATUS_URL")); v != "" {
		cfg.Assets.SyncStatusURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_SYNC_PAYLOAD")); v != "" {
		cfg.Assets.SyncPayload = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_SYNC_BASIC_AUTH_USER")); v != "" {
		cfg.Assets.SyncBasicAuthUser = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_SYNC_BASIC_AUTH_PASSWORD_ENV")); v != "" {
		cfg.Assets.SyncBasicAuthPassEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_SYNC_BEARER_TOKEN_ENV")); v != "" {
		cfg.Assets.SyncBearerTokenEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_SYNC_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_ASSETS_SYNC_TIMEOUT=%q: %w", v, err)
		}
		cfg.Assets.SyncTimeout = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_DIR")); v != "" {
		cfg.Assets.OutboxDir = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_MAX_EXPORT_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_ASSETS_MAX_EXPORT_BYTES=%q: %w", v, err)
		}
		cfg.Assets.MaxExportBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_URL")); v != "" {
		cfg.Assets.OutboxSyncURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_STATUS_URL")); v != "" {
		cfg.Assets.OutboxSyncStatusURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_PAYLOAD")); v != "" {
		cfg.Assets.OutboxSyncPayload = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_USER")); v != "" {
		cfg.Assets.OutboxSyncBasicAuthUser = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BASIC_AUTH_PASSWORD_ENV")); v != "" {
		cfg.Assets.OutboxSyncBasicAuthPassEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_BEARER_TOKEN_ENV")); v != "" {
		cfg.Assets.OutboxSyncBearerTokenEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_ASSETS_OUTBOX_SYNC_TIMEOUT=%q: %w", v, err)
		}
		cfg.Assets.OutboxSyncTimeout = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_REDIS_URL")); v != "" {
		cfg.Preview.RedisURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_REDIS_PASSWORD_ENV")); v != "" {
		cfg.Preview.RedisPasswordEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_KEY_PREFIX")); v != "" {
		cfg.Preview.KeyPrefix = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_PUBLIC_URL")); v != "" {
		cfg.Preview.PublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_SIGNING_SECRET_ENV")); v != "" {
		cfg.Preview.SigningSecretEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_DEFAULT_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_PREVIEW_DEFAULT_TTL=%q: %w", v, err)
		}
		cfg.Preview.DefaultTTL = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_MAX_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_PREVIEW_MAX_TTL=%q: %w", v, err)
		}
		cfg.Preview.MaxTTL = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_MAX_FILE_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_PREVIEW_MAX_FILE_BYTES=%q: %w", v, err)
		}
		cfg.Preview.MaxFileBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_DIAL_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_PREVIEW_DIAL_TIMEOUT=%q: %w", v, err)
		}
		cfg.Preview.DialTimeout = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_PREVIEW_IO_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_PREVIEW_IO_TIMEOUT=%q: %w", v, err)
		}
		cfg.Preview.IOTimeout = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_LOCAL_DEV_BYPASS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_LOCAL_DEV_BYPASS=%q: %w", v, err)
		}
		cfg.Auth.LocalDevBypass = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CF_TEAM_DOMAIN")); v != "" {
		cfg.Auth.CloudflareAccess.TeamDomain = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CF_AUDIENCE")); v != "" {
		cfg.Auth.CloudflareAccess.Audience = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_AUTH_MODE")); v != "" {
		cfg.Auth.Mode = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_PROVIDER")); v != "" {
		cfg.Auth.OAuth.Provider = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_PUBLIC_URL")); v != "" {
		cfg.Auth.OAuth.PublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_ISSUER")); v != "" {
		cfg.Auth.OAuth.Issuer = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_JWKS_URL")); v != "" {
		cfg.Auth.OAuth.JWKSURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_USERINFO_URL")); v != "" {
		cfg.Auth.OAuth.UserInfoURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_TOKENINFO_URL")); v != "" {
		cfg.Auth.OAuth.TokenInfoURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_OPAQUE_TOKEN_MODE")); v != "" {
		cfg.Auth.OAuth.OpaqueTokenMode = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_OPAQUE_CACHE_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_OAUTH_OPAQUE_CACHE_TTL=%q: %w", v, err)
		}
		cfg.Auth.OAuth.OpaqueCacheTTL = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_AUDIENCE")); v != "" {
		cfg.Auth.OAuth.Audience = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_ALLOWED_SUBJECTS")); v != "" {
		cfg.Auth.OAuth.AllowedSubjects = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_ALLOWED_EMAILS")); v != "" {
		cfg.Auth.OAuth.AllowedEmails = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_SCOPES_SUPPORTED")); v != "" {
		cfg.Auth.OAuth.ScopesSupported = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_CLIENT_ID")); v != "" {
		cfg.Auth.OAuth.Builtin.ClientID = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_CLIENT_SECRET_ENV")); v != "" {
		cfg.Auth.OAuth.Builtin.ClientSecretEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD_ENV")); v != "" {
		cfg.Auth.OAuth.Builtin.AdminPasswordEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_SIGNING_SECRET_ENV")); v != "" {
		cfg.Auth.OAuth.Builtin.SigningSecretEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URIS")); v != "" {
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_ALLOWED_REDIRECT_URI_PREFIXES")); v != "" {
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_ACCESS_TOKEN_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_OAUTH_ACCESS_TOKEN_TTL=%q: %w", v, err)
		}
		cfg.Auth.OAuth.Builtin.AccessTokenTTL = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_REFRESH_TOKEN_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_OAUTH_REFRESH_TOKEN_TTL=%q: %w", v, err)
		}
		cfg.Auth.OAuth.Builtin.RefreshTokenTTL = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_OAUTH_STATE_FILE")); v != "" {
		cfg.Auth.OAuth.Builtin.StateFile = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_DEFAULT_RUNTIME_MODE")); v != "" {
		cfg.Runtime.DefaultMode = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_DEVCONTAINER_IDLE_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_DEVCONTAINER_IDLE_TTL=%q: %w", v, err)
		}
		cfg.Runtime.DevContainerIdleTTL = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_MAX_RETAINED_BG_TASKS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_MAX_RETAINED_BG_TASKS=%q: %w", v, err)
		}
		cfg.Execution.MaxRetainedBGTasks = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CONTROL_CLI_POLICY_MODE")); v != "" {
		cfg.Execution.ControlCLI.PolicyMode = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_CLIS")); v != "" {
		if items := splitCSV(v); len(items) > 0 {
			cfg.Execution.ControlCLI.AllowedCLIs = items
		}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_GIT_SUBCOMMANDS")); v != "" {
		cfg.Execution.ControlCLI.AllowedGitSubcommands = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_GH_SUBCOMMANDS")); v != "" {
		cfg.Execution.ControlCLI.AllowedGHSubcommands = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CONTROL_CLI_ALLOWED_TEA_SUBCOMMANDS")); v != "" {
		cfg.Execution.ControlCLI.AllowedTeaSubcommands = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CONTROL_CLI_EXTRA_DENIED_GIT_FLAGS")); v != "" {
		cfg.Execution.ControlCLI.ExtraDeniedGitFlags = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_CONTROL_CLI_EXTRA_DENIED_GIT_SUBCOMMANDS")); v != "" {
		cfg.Execution.ControlCLI.ExtraDeniedGitSubcommands = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SANDBOX_MODE")); v != "" {
		cfg.Execution.Sandbox.Mode = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SANDBOX_EXTRA_RO_PATHS")); v != "" {
		cfg.Execution.Sandbox.ExtraROPaths = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SANDBOX_EXTRA_RW_PATHS")); v != "" {
		cfg.Execution.Sandbox.ExtraRWPaths = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SANDBOX_BLOCK_TCP")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SANDBOX_BLOCK_TCP=%q: %w", v, err)
		}
		cfg.Execution.Sandbox.BlockTCP = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_GIT_USER_NAME")); v != "" {
		cfg.Credentials.Git.UserName = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_GIT_USER_EMAIL")); v != "" {
		cfg.Credentials.Git.UserEmail = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_GIT_SSH_KEY_PATH")); v != "" {
		cfg.Credentials.Git.SSHKeyPath = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_GIT_SSH_KNOWN_HOSTS_PATH")); v != "" {
		cfg.Credentials.Git.SSHKnownHostsPath = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_GIT_SSH_STRICT_HOST_KEY_CHECKING")); v != "" {
		cfg.Credentials.Git.SSHStrictHostKeyChecking = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_GITHUB_TOKEN_ENV")); v != "" {
		cfg.Credentials.GitHub.TokenEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_GITHUB_HOST")); v != "" {
		cfg.Credentials.GitHub.Host = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_ENABLED=%q: %w", v, err)
		}
		cfg.Subagent.Enabled = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_BACKEND")); v != "" {
		cfg.Subagent.Backend = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_RUNTIME")); v != "" {
		cfg.Subagent.Runtime = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_DOCKER_IMAGE")); v != "" {
		cfg.Subagent.DockerImage = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_DOCKER_BINARY")); v != "" {
		cfg.Subagent.DockerBinary = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_NAME_PREFIX")); v != "" {
		cfg.Subagent.Container.NamePrefix = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_PIDS_LIMIT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_CONTAINER_PIDS_LIMIT=%q: %w", v, err)
		}
		cfg.Subagent.Container.PidsLimit = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_MEMORY")); v != "" {
		cfg.Subagent.Container.Memory = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_CONTAINER_CPUS")); v != "" {
		cfg.Subagent.Container.CPUs = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_BINARY")); v != "" {
		cfg.Subagent.Binary = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_MODEL")); v != "" {
		cfg.Subagent.Model = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_LLM_PROVIDER")); v != "" {
		cfg.Subagent.LLMProvider = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_MODEL")); v != "" {
		cfg.Subagent.ReviewModel = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_LLM_PROVIDER")); v != "" {
		cfg.Subagent.ReviewLLMProvider = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_API_KEY_ENVS")); v != "" {
		cfg.Subagent.APIKeyEnvs = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_SESSION_DIR")); v != "" {
		cfg.Subagent.SessionDir = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_DEFAULT_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_DEFAULT_TIMEOUT=%q: %w", v, err)
		}
		cfg.Subagent.DefaultTimeout = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_MAX_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_MAX_TIMEOUT=%q: %w", v, err)
		}
		cfg.Subagent.MaxTimeout = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_IDLE_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_IDLE_TTL=%q: %w", v, err)
		}
		cfg.Subagent.IdleTTL = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_REVIEW_ENABLED=%q: %w", v, err)
		}
		cfg.Subagent.ReviewEnabled = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_DISPATCH_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_DISPATCH_ENABLED=%q: %w", v, err)
		}
		cfg.Subagent.DispatchEnabled = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_DISPATCH_EXEC_MODE_PREFER")); v != "" {
		cfg.Subagent.DispatchExecModePrefer = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_REVIEW_MAX_DIFF_BYTES=%q: %w", v, err)
		}
		cfg.Subagent.ReviewMaxDiffBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_PROMPT")); v != "" {
		cfg.Subagent.ReviewPrompt = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_PROMPT_FILE")); v != "" {
		cfg.Subagent.ReviewPromptFile = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_FULL_REVIEW_PROMPT")); v != "" {
		cfg.Subagent.FullReviewPrompt = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_FULL_REVIEW_PROMPT_FILE")); v != "" {
		cfg.Subagent.FullReviewPromptFile = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_ENABLED=%q: %w", v, err)
		}
		cfg.Subagent.ReviewHTTP.Enabled = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_PATH")); v != "" {
		cfg.Subagent.ReviewHTTP.Path = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_BEARER_TOKEN_ENV")); v != "" {
		cfg.Subagent.ReviewHTTP.BearerTokenEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_MAX_CONCURRENT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_MAX_CONCURRENT=%q: %w", v, err)
		}
		cfg.Subagent.ReviewHTTP.MaxConcurrent = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_RATE_LIMIT_PER_MIN")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SUBAGENT_REVIEW_HTTP_RATE_LIMIT_PER_MIN=%q: %w", v, err)
		}
		cfg.Subagent.ReviewHTTP.RateLimitPerMin = n
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_TASK_LOG_DIR")); v != "" {
		cfg.Logging.TaskLogDir = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_TASK_LOG_RETENTION")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_TASK_LOG_RETENTION=%q: %w", v, err)
		}
		cfg.Logging.TaskLogRetention = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS")); v != "" {
		//Why: Allow explicit "none" sentinel so env-only deployments can clear default always_notify_kinds.
		if strings.EqualFold(v, "none") {
			cfg.Notifications.AlwaysNotifyKinds = []string{}
		} else if kinds := splitCSV(v); len(kinds) > 0 {
			cfg.Notifications.AlwaysNotifyKinds = kinds
		}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_NOTIFY_MIN_BG_DURATION=%q: %w", v, err)
		}
		cfg.Notifications.MinBGDuration = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_EMAIL_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_EMAIL_ENABLED=%q: %w", v, err)
		}
		cfg.Notifications.Email.Enabled = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SMTP_HOST")); v != "" {
		cfg.Notifications.Email.SMTPHost = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SMTP_PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SMTP_PORT=%q: %w", v, err)
		}
		cfg.Notifications.Email.SMTPPort = p
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SMTP_USERNAME")); v != "" {
		cfg.Notifications.Email.Username = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SMTP_PASSWORD_ENV")); v != "" {
		cfg.Notifications.Email.PasswordEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_SMTP_USE_IMPLICIT_TLS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_SMTP_USE_IMPLICIT_TLS=%q: %w", v, err)
		}
		cfg.Notifications.Email.UseImplicitTLS = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_EMAIL_FROM")); v != "" {
		cfg.Notifications.Email.From = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_EMAIL_TO")); v != "" {
		if recipients := splitCSV(v); len(recipients) > 0 {
			cfg.Notifications.Email.To = recipients
		}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_EMAIL_SUBJECT_PREFIX")); v != "" {
		cfg.Notifications.Email.SubjectPrefix = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_EMAIL_ON_STATUSES")); v != "" {
		if statuses := splitCSV(v); len(statuses) > 0 {
			cfg.Notifications.Email.OnStatuses = statuses
		}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_EMAIL_SEND_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_EMAIL_SEND_TIMEOUT=%q: %w", v, err)
		}
		cfg.Notifications.Email.SendTimeout = Duration{Duration: d}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_WEBHOOK_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_WEBHOOK_ENABLED=%q: %w", v, err)
		}
		cfg.Notifications.Webhook.Enabled = b
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_WEBHOOK_URL")); v != "" {
		cfg.Notifications.Webhook.URL = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_WEBHOOK_BEARER_TOKEN_ENV")); v != "" {
		cfg.Notifications.Webhook.BearerTokenEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_WEBHOOK_SECRET_ENV")); v != "" {
		cfg.Notifications.Webhook.SecretEnv = v
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_WEBHOOK_ON_STATUSES")); v != "" {
		if statuses := splitCSV(v); len(statuses) > 0 {
			cfg.Notifications.Webhook.OnStatuses = statuses
		}
	}
	if v := strings.TrimSpace(os.Getenv("WORKSPACE_MCP_WEBHOOK_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid WORKSPACE_MCP_WEBHOOK_TIMEOUT=%q: %w", v, err)
		}
		cfg.Notifications.Webhook.Timeout = Duration{Duration: d}
	}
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

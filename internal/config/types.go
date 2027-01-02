package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Duration wraps time.Duration for human-readable string serialization (e.g. "30s", "5m").
type Duration struct {
	time.Duration
}

// UnmarshalJSON parses a JSON string duration or integer nanoseconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if strings.TrimSpace(s) == "" {
			d.Duration = 0
			return nil
		}
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}
		d.Duration = parsed
		return nil
	}
	var ns int64
	if err := json.Unmarshal(b, &ns); err == nil {
		d.Duration = time.Duration(ns)
		return nil
	}
	return fmt.Errorf("invalid duration value: %s", string(b))
}

// MarshalJSON encodes the duration as a Go duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

// Config is the root externalized configuration for workspace-mcp.
type Config struct {
	Server        ServerConfig        `json:"server"`
	Auth          AuthConfig          `json:"auth"`
	Workspace     WorkspaceConfig     `json:"workspace"`
	Preview       PreviewConfig       `json:"preview"`
	Runtime       RuntimeConfig       `json:"runtime"`
	Execution     ExecutionConfig     `json:"execution"`
	Credentials   CredentialsConfig   `json:"credentials"`
	Logging       LoggingConfig       `json:"logging"`
	Notifications NotificationsConfig `json:"notifications"`
	Sideload      SideloadConfig      `json:"sideload"`
}

// AssetsConfig configures an optional shared read-only asset inbox directory
// and an optional internal HTTP trigger for on-demand sidecar synchronization (e.g. rclone rcd).
// When InboxDir is empty, inbox tools are not registered on the MCP server.
type AssetsConfig struct {
	InboxDir                   string   `json:"inbox_dir"`
	MaxImportBytes             int64    `json:"max_import_bytes"`
	SyncURL                    string   `json:"sync_url"`
	SyncStatusURL              string   `json:"sync_status_url"`
	SyncPayload                string   `json:"sync_payload"`
	SyncBasicAuthUser          string   `json:"sync_basic_auth_user"`
	SyncBasicAuthPassEnv       string   `json:"sync_basic_auth_password_env"`
	SyncBearerTokenEnv         string   `json:"sync_bearer_token_env"`
	SyncTimeout                Duration `json:"sync_timeout"`
	OutboxDir                  string   `json:"outbox_dir"`
	MaxExportBytes             int64    `json:"max_export_bytes"`
	OutboxSyncURL              string   `json:"outbox_sync_url"`
	OutboxSyncStatusURL        string   `json:"outbox_sync_status_url"`
	OutboxSyncPayload          string   `json:"outbox_sync_payload"`
	OutboxSyncBasicAuthUser    string   `json:"outbox_sync_basic_auth_user"`
	OutboxSyncBasicAuthPassEnv string   `json:"outbox_sync_basic_auth_password_env"`
	OutboxSyncBearerTokenEnv   string   `json:"outbox_sync_bearer_token_env"`
	OutboxSyncTimeout          Duration `json:"outbox_sync_timeout"`
}

// PreviewConfig configures optional ephemeral signed preview links backed by a pluggable
// Redis/Valkey sidecar (RESP2). When RedisURL is empty, preview link functionality is
// disabled and the create_preview_link MCP tool is not registered.
type PreviewConfig struct {
	RedisURL         string   `json:"redis_url"`
	RedisPasswordEnv string   `json:"redis_password_env"`
	KeyPrefix        string   `json:"key_prefix"`
	PublicURL        string   `json:"public_url"`
	SigningSecretEnv string   `json:"signing_secret_env"`
	DefaultTTL       Duration `json:"default_ttl"`
	MaxTTL           Duration `json:"max_ttl"`
	MaxFileBytes     int64    `json:"max_file_bytes"`
	DialTimeout      Duration `json:"dial_timeout"`
	IOTimeout        Duration `json:"io_timeout"`
}

// ServerConfig controls HTTP listener and endpoint settings.
type ServerConfig struct {
	ListenAddr       string                 `json:"listen_addr"`
	AllowedHosts     []string               `json:"allowed_hosts"`
	TrustedProxies   []string               `json:"trusted_proxies"`
	ClientIPHeader   string                 `json:"client_ip_header"`
	MCPPath          string                 `json:"mcp_path"`
	HealthPath       string                 `json:"health_path"`
	TasksUIEnabled   bool                   `json:"tasks_ui_enabled"`
	TasksPath        string                 `json:"tasks_path"`
	ReadTimeout      Duration               `json:"read_timeout"`
	WriteTimeout     Duration               `json:"write_timeout"`
	IdleTimeout      Duration               `json:"idle_timeout"`
	InternalListener InternalListenerConfig `json:"internal_listener"`
}

// InternalListenerConfig configures an optional, isolated secondary HTTP listener
// for local or private-LAN MCP clients with an independent authentication policy.
// Disabled by default when ListenAddr is empty.
type InternalListenerConfig struct {
	ListenAddr        string   `json:"listen_addr"`
	AuthMode          string   `json:"auth_mode"`
	BearerTokenEnv    string   `json:"bearer_token_env"`
	ClientID          string   `json:"client_id"`
	AllowedHosts      []string `json:"allowed_hosts"`
	AllowedOrigins    []string `json:"allowed_origins"`
	AllowWildcardBind bool     `json:"allow_wildcard_bind"`
}

// AuthConfig controls authentication mode (oauth [default], cloudflare_access, or both)
// and opt-in local development bypass (disabled by default).
type AuthConfig struct {
	LocalDevBypass   bool                   `json:"local_dev_bypass"`
	Mode             string                 `json:"mode"`
	PublicOrigin     string                 `json:"public_origin"`
	CloudflareAccess CloudflareAccessConfig `json:"cloudflare_access"`
	OAuth            OAuthConfig            `json:"oauth"`
}

// OAuthConfig configures standard MCP OAuth 2.0 authentication.
// Provider defaults to "builtin" (self-hosted single-user Authorization Server with zero
// third-party dependencies). Set Provider to "external" to verify tokens issued by a
// third-party OIDC/OAuth IdP (JWT via JWKS or opaque access tokens via userinfo/tokeninfo).
type OAuthConfig struct {
	Provider            string             `json:"provider"`
	PublicURL           string             `json:"public_url"`
	Builtin             BuiltinOAuthConfig `json:"builtin"`
	Issuer              string             `json:"issuer"`
	JWKSURL             string             `json:"jwks_url"`
	UserInfoURL         string             `json:"userinfo_url"`
	TokenInfoURL        string             `json:"tokeninfo_url"`
	OpaqueTokenMode     string             `json:"opaque_token_mode"`
	OpaqueCacheTTL      Duration           `json:"opaque_cache_ttl"`
	Audience            string             `json:"audience"`
	AllowedSubjects     []string           `json:"allowed_subjects"`
	AllowedEmails       []string           `json:"allowed_emails"`
	ScopesSupported     []string           `json:"scopes_supported"`
	ClockSkew           Duration           `json:"clock_skew"`
	JWKSRefreshInterval Duration           `json:"jwks_refresh_interval"`
}

// BuiltinOAuthClientConfig configures an individual registered OAuth 2.0 client under
// auth.oauth.builtin.clients (keyed by client_id). When redirect allowlists are omitted on a
// client entry, it inherits the top-level auth.oauth.builtin redirect allowlists.
type BuiltinOAuthClientConfig struct {
	ClientSecretEnv            string          `json:"client_secret_env"`
	AllowedRedirectURIs        []string        `json:"allowed_redirect_uris"`
	AllowedRedirectURIPrefixes []string        `json:"allowed_redirect_uri_prefixes"`
	Role                       string          `json:"role"`
	AllowedTools               StringAllowlist `json:"allowed_tools,omitzero" yaml:"allowed_tools,omitempty"`
	SideloadAllowedTools       StringAllowlist `json:"sideload_allowed_tools,omitzero" yaml:"sideload_allowed_tools,omitempty"`
	DeniedTools                []string        `json:"denied_tools"`
	AllowedProjects            StringAllowlist `json:"allowed_projects,omitzero" yaml:"allowed_projects,omitempty"`
	AllowSharedSpaceWrite      bool            `json:"allow_shared_space_write"`
	AllowSubagentReview        bool            `json:"allow_subagent_review"`
	AllowSubagentDispatch      bool            `json:"allow_subagent_dispatch"`
	MaxBGWaitTimeout           Duration        `json:"max_bg_wait_timeout,omitempty"`
}

// BuiltinOAuthConfig configures the built-in single-user OAuth 2.0 Authorization Server
// (RFC 8414 + Authorization Code + mandatory PKCE S256 + refresh token rotation).
// Supports either legacy single-client fields (client_id + client_secret_env) or
// multiple named clients via the clients map (keyed by client_id).
// All secrets are injected via environment variables named in *_env fields.
type BuiltinOAuthConfig struct {
	ClientID                   string                              `json:"client_id"`
	ClientSecretEnv            string                              `json:"client_secret_env"`
	AdminPasswordEnv           string                              `json:"admin_password_env"`
	SigningSecretEnv           string                              `json:"signing_secret_env"`
	AllowedRedirectURIs        []string                            `json:"allowed_redirect_uris"`
	AllowedRedirectURIPrefixes []string                            `json:"allowed_redirect_uri_prefixes"`
	Clients                    map[string]BuiltinOAuthClientConfig `json:"clients"`
	AccessTokenTTL             Duration                            `json:"access_token_ttl"`
	RefreshTokenTTL            Duration                            `json:"refresh_token_ttl"`
	StateFile                  string                              `json:"state_file"`
}

// CloudflareAccessConfig holds Cloudflare Access JWT validation parameters.
type CloudflareAccessConfig struct {
	TeamDomain                  string   `json:"team_domain"`
	Audience                    string   `json:"audience"`
	ClockSkew                   Duration `json:"clock_skew"`
	JWKSRefreshInterval         Duration `json:"jwks_refresh_interval"`
	AllowServiceTokenCSRFBypass bool     `json:"allow_service_token_csrf_bypass"`
	AllowedServiceTokenIDs      []string `json:"allowed_service_token_ids"`
}

// WorkspaceConfig defines the allowed workspace root, optional project allowlist,
// and optional dot-free host aliases for URL-free clone_repo calls.
const (
	// EditToolModeApplyPatch registers only apply_patch (default, backward compatible).
	EditToolModeApplyPatch = "apply_patch"
	// EditToolModeEditFile registers only edit_file (structured search/replace + create/delete).
	EditToolModeEditFile = "edit_file"
)

// EffectiveEditToolMode returns the canonical edit tool mode ("apply_patch" or "edit_file"),
// defaulting empty strings to EditToolModeApplyPatch for backward compatibility.
func EffectiveEditToolMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), EditToolModeEditFile) {
		return EditToolModeEditFile
	}
	return EditToolModeApplyPatch
}

type WorkspaceConfig struct {
	Root              string            `json:"root"`
	EditToolMode      string            `json:"edit_tool_mode"`
	AllowedProjects   StringAllowlist   `json:"allowed_projects,omitzero" yaml:"allowed_projects,omitempty"`
	AllowedCloneHosts []string          `json:"allowed_clone_hosts"`
	HostAliases       map[string]string `json:"host_aliases"`
}

// RuntimeConfig controls Direct vs DevContainer execution routing.
type RuntimeConfig struct {
	DefaultMode         string                     `json:"default_mode"`
	DevContainerCLI     string                     `json:"devcontainer_cli"`
	DevContainerIdleTTL Duration                   `json:"devcontainer_idle_ttl"`
	ProjectOverrides    map[string]ProjectOverride `json:"project_overrides"`
}

// ProjectOverride overrides runtime routing for a specific project directory name.
type ProjectOverride struct {
	Mode string `json:"mode"`
}

// GitCommitPolicyConfig configures the control-plane pre-commit policy gate
// evaluated before `run_control_cli(cli="git", args=["commit", ...])`.
type GitCommitPolicyConfig struct {
	Enabled                    bool                              `json:"enabled"`
	RequireBilingualParity     *bool                             `json:"require_bilingual_parity,omitempty"`
	CheckBilingualLinks        *bool                             `json:"check_bilingual_links,omitempty"`
	EnforceDocBranchOnly       *bool                             `json:"enforce_doc_branch_only,omitempty"`
	EnforceDesignBranchOnly    *bool                             `json:"enforce_design_branch_only,omitempty"`
	BlockReleaseWithDesignDocs *bool                             `json:"block_release_with_design_docs,omitempty"`
	DesignDocMaxBytes          *int64                            `json:"design_doc_max_bytes,omitempty"`
	AllowedBranchPrefixes      []string                          `json:"allowed_branch_prefixes,omitempty"`
	PublicSurfaceGlobs         []string                          `json:"public_surface_globs,omitempty"`
	DocGlobs                   []string                          `json:"doc_globs,omitempty"`
	DocsReviewedTrailer        string                            `json:"docs_reviewed_trailer,omitempty"`
	Projects                   map[string]GitCommitProjectPolicy `json:"projects,omitempty"`
}

// GitCommitProjectPolicy overrides git_commit_policy settings for a specific
// repository (<host>/<owner>/<repo>) or host/org prefix.
type GitCommitProjectPolicy struct {
	Enabled                    *bool    `json:"enabled,omitempty"`
	RequireBilingualParity     *bool    `json:"require_bilingual_parity,omitempty"`
	CheckBilingualLinks        *bool    `json:"check_bilingual_links,omitempty"`
	EnforceDocBranchOnly       *bool    `json:"enforce_doc_branch_only,omitempty"`
	EnforceDesignBranchOnly    *bool    `json:"enforce_design_branch_only,omitempty"`
	BlockReleaseWithDesignDocs *bool    `json:"block_release_with_design_docs,omitempty"`
	DesignDocMaxBytes          *int64   `json:"design_doc_max_bytes,omitempty"`
	AllowedBranchPrefixes      []string `json:"allowed_branch_prefixes,omitempty"`
	PublicSurfaceGlobs         []string `json:"public_surface_globs,omitempty"`
	DocGlobs                   []string `json:"doc_globs,omitempty"`
	DocsReviewedTrailer        string   `json:"docs_reviewed_trailer,omitempty"`
}

// ForgeWorkflowConfig configures the unified forge_workflow tool and optional
// evidence-backed PR create/merge gate for gh/tea.
type ForgeWorkflowConfig struct {
	PRGateEnabled           bool     `json:"pr_gate_enabled"`
	RequireVerifiedEvidence bool     `json:"require_verified_evidence"`
	ExemptPrefixes          []string `json:"exempt_prefixes,omitempty"`
	TemplateDir             string   `json:"template_dir,omitempty"`
}

// ControlCLIConfig configures allowlist/denylist policy for run_control_cli.
// Built-in mandatory denylist entries (-C, -c, --git-dir, --work-tree, --config-env,
// --exec-path, and the git "config" subcommand) are always enforced and cannot be removed.
type ControlCLIConfig struct {
	PolicyMode                string                `json:"policy_mode"`
	AllowedCLIs               []string              `json:"allowed_clis"`
	AllowedGitGlobalFlags     []string              `json:"allowed_git_global_flags"`
	AllowedGitSubcommands     []string              `json:"allowed_git_subcommands"`
	AllowedGHSubcommands      []string              `json:"allowed_gh_subcommands"`
	AllowedTeaSubcommands     []string              `json:"allowed_tea_subcommands"`
	ExtraDeniedGitFlags       []string              `json:"extra_denied_git_flags"`
	ExtraDeniedGitSubcommands []string              `json:"extra_denied_git_subcommands"`
	GitCommitPolicy           GitCommitPolicyConfig `json:"git_commit_policy"`
	ForgeWorkflow             ForgeWorkflowConfig   `json:"forge_workflow"`
}

// SandboxConfig configures Linux Landlock confinement for control-plane DirectExecutor
// commands (run_python and direct-mode run_bash / start_bg).
type SandboxConfig struct {
	Mode         string   `json:"mode"`
	ExtraROPaths []string `json:"extra_ro_paths"`
	ExtraRWPaths []string `json:"extra_rw_paths"`
	BlockTCP     bool     `json:"block_tcp"`
}

// WorkflowGuidanceConfig toggles optional built-in progressive-disclosure
// soft guardrails returned on workflow tool transitions (default disabled).
type WorkflowGuidanceConfig struct {
	Enabled                      bool   `json:"enabled"`
	ConfirmationMode             string `json:"confirmation_mode"`
	ReviewLessonReminderInterval int    `json:"review_lesson_reminder_interval"`
}

// ExecutionConfig bounds command execution timeouts, concurrency, and output sizes.
type ExecutionConfig struct {
	DefaultSyncTimeout     Duration               `json:"default_sync_timeout"`
	MaxSyncTimeout         Duration               `json:"max_sync_timeout"`
	MaxSyncTasks           int                    `json:"max_sync_tasks"`
	MaxBGTasks             int                    `json:"max_bg_tasks"`
	MaxRetainedBGTasks     int                    `json:"max_retained_bg_tasks"`
	BGTaskRetention        Duration               `json:"bg_task_retention"`
	DefaultBGTimeout       Duration               `json:"default_bg_timeout"`
	MaxBGTimeout           Duration               `json:"max_bg_timeout"`
	DefaultBGWaitTimeout   Duration               `json:"default_bg_wait_timeout"`
	MaxBGWaitTimeout       Duration               `json:"max_bg_wait_timeout"`
	BGWaitProgressInterval Duration               `json:"bg_wait_progress_interval"`
	MaxInlineOutputBytes   int                    `json:"max_inline_output_bytes"`
	RedactEnvKeys          []string               `json:"redact_env_keys"`
	ControlCLI             ControlCLIConfig       `json:"control_cli"`
	WorkflowGuidance       WorkflowGuidanceConfig `json:"workflow_guidance"`
	Sandbox                SandboxConfig          `json:"sandbox"`
}

// CredentialsConfig configures instance-level control-plane credentials for git, gh, and tea.
// Secret values are never stored in config files and must be provided via environment variables
// referenced by *_env fields (or dedicated per-instance SSH key files).
//
// When a tool section is configured, workspace-mcp isolates that tool from host-mounted configs
// (~/.gitconfig, ~/.ssh, ~/.config/gh, ~/.config/tea) by default. When left unconfigured,
// control-plane CLI calls fall back to container/mounted configs for local single-user dev.
type CredentialsConfig struct {
	Git    GitCredentialsConfig              `json:"git"`
	GitHub GitHubCredentialsConfig           `json:"github"`
	Gitea  map[string]GiteaCredentialsConfig `json:"gitea"`
}

// GitHostCredentialsConfig configures per-host overrides for control-plane git author
// identity and SSH transport. Empty fields inherit from the global credentials.git defaults.
type GitHostCredentialsConfig struct {
	UserName                 string `json:"user_name"`
	UserEmail                string `json:"user_email"`
	SSHKeyPath               string `json:"ssh_key_path"`
	SSHKnownHostsPath        string `json:"ssh_known_hosts_path"`
	SSHStrictHostKeyChecking string `json:"ssh_strict_host_key_checking"`
}

// GitCredentialsConfig configures control-plane git author identity and optional SSH transport.
type GitCredentialsConfig struct {
	UserName                 string                              `json:"user_name"`
	UserEmail                string                              `json:"user_email"`
	SSHKeyPath               string                              `json:"ssh_key_path"`
	SSHKnownHostsPath        string                              `json:"ssh_known_hosts_path"`
	SSHStrictHostKeyChecking string                              `json:"ssh_strict_host_key_checking"`
	Hosts                    map[string]GitHostCredentialsConfig `json:"hosts"`
	InsecureURLs             []string                            `json:"insecure_urls"`
}

// GitHubCredentialsConfig configures control-plane gh CLI and HTTPS git authentication.
type GitHubCredentialsConfig struct {
	TokenEnv string `json:"token_env"`
	Host     string `json:"host"`
}

// GiteaCredentialsConfig configures a named control-plane Gitea login for tea and HTTPS git.
type GiteaCredentialsConfig struct {
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
	User     string `json:"user"`
	Default  bool   `json:"default"`
	Insecure bool   `json:"insecure"`
}

// SubagentConfig configures an optional sideloaded coding agent (default backend: "pi").
// All orchestration, RBAC enforcement, diff/prompt assembly, and optional CI HTTP exposure
// live inside workspace-mcp; LLM API keys are referenced strictly via api_key_envs and
// forwarded only to the subagent process or managed DinD container.
const (
	// DefaultReviewMaxDiffBytes is the default cap (64 KiB) for unified diff patches
	// injected into diff-mode code review prompts.
	DefaultReviewMaxDiffBytes = 64 * 1024
	// MaxReviewMaxDiffBytes is the hard upper bound (512 KiB) for injected diff patches.
	MaxReviewMaxDiffBytes = 512 * 1024
)

type SubagentConfig struct {
	Enabled                bool                          `json:"enabled"`
	Backend                string                        `json:"backend"`
	Runtime                string                        `json:"runtime"`
	DockerImage            string                        `json:"docker_image"`
	DockerBinary           string                        `json:"docker_binary"`
	Container              SubagentContainerConfig       `json:"container"`
	Binary                 string                        `json:"binary"`
	Model                  string                        `json:"model"`
	LLMProvider            string                        `json:"llm_provider"`
	ReviewModel            string                        `json:"review_model"`
	ReviewLLMProvider      string                        `json:"review_llm_provider"`
	APIKeyEnvs             []string                      `json:"api_key_envs"`
	SessionDir             string                        `json:"session_dir"`
	DefaultTimeout         Duration                      `json:"default_timeout"`
	MaxTimeout             Duration                      `json:"max_timeout"`
	IdleTTL                Duration                      `json:"idle_ttl"`
	ReviewEnabled          bool                          `json:"review_enabled"`
	DispatchEnabled        bool                          `json:"dispatch_enabled"`
	DispatchExecModePrefer string                        `json:"dispatch_exec_mode_prefer"`
	ReviewMaxDiffBytes     int                           `json:"review_max_diff_bytes"`
	ReviewPrompt           string                        `json:"review_prompt"`
	ReviewPromptFile       string                        `json:"review_prompt_file"`
	FullReviewPrompt       string                        `json:"full_review_prompt"`
	FullReviewPromptFile   string                        `json:"full_review_prompt_file"`
	ReviewHTTP             SubagentReviewHTTPConfig      `json:"review_http"`
	Roles                  map[string]SubagentRoleConfig `json:"roles,omitempty"`
}

// SubagentRoleConfig defines a named surgical-team role profile (e.g. assistant, clerk)
// binding heterogeneous model/provider, execution plane, and hard write-scope boundaries.
type SubagentRoleConfig struct {
	Model              string   `json:"model,omitempty"`
	LLMProvider        string   `json:"llm_provider,omitempty"`
	ExtraArgs          []string `json:"extra_args,omitempty"`
	ExecMode           string   `json:"exec_mode,omitempty"`
	WritablePaths      []string `json:"writable_paths,omitempty"`
	DeniedPaths        []string `json:"denied_paths,omitempty"`
	AllowWriteOverride bool     `json:"allow_write_override,omitempty"`
	SystemPrompt       string   `json:"system_prompt,omitempty"`
	Timeout            Duration `json:"timeout,omitempty"`
}

// SubagentContainerConfig configures Docker naming, security, and resource bounds for managed subagent containers.
type SubagentContainerConfig struct {
	NamePrefix string `json:"name_prefix"`
	PidsLimit  int    `json:"pids_limit"`
	Memory     string `json:"memory"`
	CPUs       string `json:"cpus"`
}

// SubagentReviewHTTPConfig controls the optional standalone POST /v1/review HTTP endpoint
// hosted on workspace-mcp for direct GitHub Actions / Gitea Actions CI integration.
type SubagentReviewHTTPConfig struct {
	Enabled         bool   `json:"enabled"`
	Path            string `json:"path"`
	BearerTokenEnv  string `json:"bearer_token_env"`
	MaxConcurrent   int    `json:"max_concurrent"`
	RateLimitPerMin int    `json:"rate_limit_per_min"`
}

// LoggingConfig configures log verbosity and task log persistence directory.
type LoggingConfig struct {
	Level            string   `json:"level"`
	TaskLogDir       string   `json:"task_log_dir"`
	TaskLogRetention Duration `json:"task_log_retention"`
}

// NotificationsConfig configures asynchronous task completion notifications.
type NotificationsConfig struct {
	AlwaysNotifyKinds []string                  `json:"always_notify_kinds"`
	MinBGDuration     Duration                  `json:"min_bg_duration"`
	Email             EmailNotificationConfig   `json:"email"`
	Webhook           WebhookNotificationConfig `json:"webhook"`
}

// WebhookNotificationConfig configures optional HTTP webhook POST alerts on background task completion.
// Secrets (bearer token and HMAC signing key) are never stored in config files and must be provided via *_env.
type WebhookNotificationConfig struct {
	Enabled        bool     `json:"enabled"`
	URL            string   `json:"url"`
	BearerTokenEnv string   `json:"bearer_token_env"`
	SecretEnv      string   `json:"secret_env"`
	OnStatuses     []string `json:"on_statuses"`
	Timeout        Duration `json:"timeout"`
}

// EmailNotificationConfig configures optional SMTP email alerts on background task completion.
// SMTP passwords are never stored in config files and must be provided via the env var named in PasswordEnv.
type EmailNotificationConfig struct {
	Enabled        bool     `json:"enabled"`
	SMTPHost       string   `json:"smtp_host"`
	SMTPPort       int      `json:"smtp_port"`
	Username       string   `json:"username"`
	PasswordEnv    string   `json:"password_env"`
	From           string   `json:"from"`
	To             []string `json:"to"`
	SubjectPrefix  string   `json:"subject_prefix"`
	OnStatuses     []string `json:"on_statuses"`
	UseImplicitTLS bool     `json:"use_implicit_tls"`
	SendTimeout    Duration `json:"send_timeout"`
}

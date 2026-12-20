package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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
	Assets        AssetsConfig        `json:"assets"`
	Preview       PreviewConfig       `json:"preview"`
	Runtime       RuntimeConfig       `json:"runtime"`
	Execution     ExecutionConfig     `json:"execution"`
	Credentials   CredentialsConfig   `json:"credentials"`
	Subagent      SubagentConfig      `json:"subagent"`
	Logging       LoggingConfig       `json:"logging"`
	Notifications NotificationsConfig `json:"notifications"`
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
	ListenAddr     string   `json:"listen_addr"`
	AllowedHosts   []string `json:"allowed_hosts"`
	TrustedProxies []string `json:"trusted_proxies"`
	ClientIPHeader string   `json:"client_ip_header"`
	MCPPath        string   `json:"mcp_path"`
	HealthPath     string   `json:"health_path"`
	TasksUIEnabled bool     `json:"tasks_ui_enabled"`
	TasksPath      string   `json:"tasks_path"`
	ReadTimeout    Duration `json:"read_timeout"`
	WriteTimeout   Duration `json:"write_timeout"`
	IdleTimeout    Duration `json:"idle_timeout"`
}

// AuthConfig controls authentication mode (oauth [default], cloudflare_access, or both)
// and opt-in local development bypass (disabled by default).
type AuthConfig struct {
	LocalDevBypass   bool                   `json:"local_dev_bypass"`
	Mode             string                 `json:"mode"`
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
	ClientSecretEnv            string   `json:"client_secret_env"`
	AllowedRedirectURIs        []string `json:"allowed_redirect_uris"`
	AllowedRedirectURIPrefixes []string `json:"allowed_redirect_uri_prefixes"`
	Role                       string   `json:"role"`
	AllowedTools               []string `json:"allowed_tools"`
	DeniedTools                []string `json:"denied_tools"`
	AllowedProjects            []string `json:"allowed_projects"`
	AllowSharedSpaceWrite      bool     `json:"allow_shared_space_write"`
	AllowSubagentReview        bool     `json:"allow_subagent_review"`
	AllowSubagentDispatch      bool     `json:"allow_subagent_dispatch"`
	MaxBGWaitTimeout           Duration `json:"max_bg_wait_timeout,omitempty"`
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
	TeamDomain          string   `json:"team_domain"`
	Audience            string   `json:"audience"`
	ClockSkew           Duration `json:"clock_skew"`
	JWKSRefreshInterval Duration `json:"jwks_refresh_interval"`
}

// WorkspaceConfig defines the allowed workspace root, optional project allowlist,
// and optional dot-free host aliases for URL-free clone_repo calls.
type WorkspaceConfig struct {
	Root              string            `json:"root"`
	AllowedProjects   []string          `json:"allowed_projects"`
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
	Enabled                bool                              `json:"enabled"`
	RequireBilingualParity *bool                             `json:"require_bilingual_parity,omitempty"`
	CheckBilingualLinks    *bool                             `json:"check_bilingual_links,omitempty"`
	EnforceDocBranchOnly   *bool                             `json:"enforce_doc_branch_only,omitempty"`
	AllowedBranchPrefixes  []string                          `json:"allowed_branch_prefixes,omitempty"`
	PublicSurfaceGlobs     []string                          `json:"public_surface_globs,omitempty"`
	DocGlobs               []string                          `json:"doc_globs,omitempty"`
	DocsReviewedTrailer    string                            `json:"docs_reviewed_trailer,omitempty"`
	Projects               map[string]GitCommitProjectPolicy `json:"projects,omitempty"`
}

// GitCommitProjectPolicy overrides git_commit_policy settings for a specific
// repository (<host>/<owner>/<repo>) or host/org prefix.
type GitCommitProjectPolicy struct {
	Enabled                *bool    `json:"enabled,omitempty"`
	RequireBilingualParity *bool    `json:"require_bilingual_parity,omitempty"`
	CheckBilingualLinks    *bool    `json:"check_bilingual_links,omitempty"`
	EnforceDocBranchOnly   *bool    `json:"enforce_doc_branch_only,omitempty"`
	AllowedBranchPrefixes  []string `json:"allowed_branch_prefixes,omitempty"`
	PublicSurfaceGlobs     []string `json:"public_surface_globs,omitempty"`
	DocGlobs               []string `json:"doc_globs,omitempty"`
	DocsReviewedTrailer    string   `json:"docs_reviewed_trailer,omitempty"`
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

// ExecutionConfig bounds command execution timeouts, concurrency, and output sizes.
type ExecutionConfig struct {
	DefaultSyncTimeout     Duration         `json:"default_sync_timeout"`
	MaxSyncTimeout         Duration         `json:"max_sync_timeout"`
	MaxBGTasks             int              `json:"max_bg_tasks"`
	MaxRetainedBGTasks     int              `json:"max_retained_bg_tasks"`
	BGTaskRetention        Duration         `json:"bg_task_retention"`
	DefaultBGTimeout       Duration         `json:"default_bg_timeout"`
	MaxBGTimeout           Duration         `json:"max_bg_timeout"`
	DefaultBGWaitTimeout   Duration         `json:"default_bg_wait_timeout"`
	MaxBGWaitTimeout       Duration         `json:"max_bg_wait_timeout"`
	BGWaitProgressInterval Duration         `json:"bg_wait_progress_interval"`
	MaxInlineOutputBytes   int              `json:"max_inline_output_bytes"`
	RedactEnvKeys          []string         `json:"redact_env_keys"`
	ControlCLI             ControlCLIConfig `json:"control_cli"`
	Sandbox                SandboxConfig    `json:"sandbox"`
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
	Email   EmailNotificationConfig   `json:"email"`
	Webhook WebhookNotificationConfig `json:"webhook"`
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

// Default returns a secure-by-default baseline configuration with built-in self-hosted
// OAuth 2.0 enabled (zero third-party dependencies, local_dev_bypass=false).
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			ListenAddr:     "127.0.0.1:8080",
			MCPPath:        "/mcp",
			HealthPath:     "/healthz",
			TasksUIEnabled: true,
			TasksPath:      "/tasks",
			ReadTimeout:    Duration{Duration: 30 * time.Second},
			WriteTimeout:   Duration{Duration: 120 * time.Second},
			IdleTimeout:    Duration{Duration: 120 * time.Second},
		},
		Auth: AuthConfig{
			LocalDevBypass: false,
			Mode:           "oauth",
			CloudflareAccess: CloudflareAccessConfig{
				ClockSkew:           Duration{Duration: time.Minute},
				JWKSRefreshInterval: Duration{Duration: time.Hour},
			},
			OAuth: OAuthConfig{
				Provider:        "builtin",
				OpaqueTokenMode: "auto",
				OpaqueCacheTTL:  Duration{Duration: time.Minute},
				ScopesSupported: []string{"mcp"},
				Builtin: BuiltinOAuthConfig{
					ClientID:         "workspace-mcp-client",
					ClientSecretEnv:  "WORKSPACE_MCP_OAUTH_CLIENT_SECRET",
					AdminPasswordEnv: "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD",
					SigningSecretEnv: "WORKSPACE_MCP_OAUTH_SIGNING_SECRET",
					AccessTokenTTL:   Duration{Duration: time.Hour},
					RefreshTokenTTL:  Duration{Duration: 30 * 24 * time.Hour},
				},
				ClockSkew:           Duration{Duration: time.Minute},
				JWKSRefreshInterval: Duration{Duration: time.Hour},
			},
		},
		Workspace: WorkspaceConfig{
			AllowedCloneHosts: []string{},
			HostAliases:       map[string]string{},
		},
		Assets: AssetsConfig{
			MaxImportBytes:    50 * 1024 * 1024,
			SyncTimeout:       Duration{Duration: 30 * time.Second},
			MaxExportBytes:    50 * 1024 * 1024,
			OutboxSyncTimeout: Duration{Duration: 30 * time.Second},
		},
		Preview: PreviewConfig{
			KeyPrefix:    "workspace-mcp:preview:",
			DefaultTTL:   Duration{Duration: 30 * time.Minute},
			MaxTTL:       Duration{Duration: 2 * time.Hour},
			MaxFileBytes: 50 * 1024 * 1024,
			DialTimeout:  Duration{Duration: 5 * time.Second},
			IOTimeout:    Duration{Duration: 30 * time.Second},
		},
		Runtime: RuntimeConfig{
			DefaultMode:         "auto",
			DevContainerCLI:     "devcontainer",
			DevContainerIdleTTL: Duration{Duration: 2 * time.Hour},
			ProjectOverrides:    map[string]ProjectOverride{},
		},
		Execution: ExecutionConfig{
			DefaultSyncTimeout:     Duration{Duration: 30 * time.Second},
			MaxSyncTimeout:         Duration{Duration: 45 * time.Second},
			MaxBGTasks:             8,
			MaxRetainedBGTasks:     32,
			BGTaskRetention:        Duration{Duration: 48 * time.Hour},
			DefaultBGTimeout:       Duration{Duration: 30 * time.Minute},
			MaxBGTimeout:           Duration{Duration: 4 * time.Hour},
			DefaultBGWaitTimeout:   Duration{Duration: 25 * time.Second},
			MaxBGWaitTimeout:       Duration{Duration: 60 * time.Second},
			BGWaitProgressInterval: Duration{Duration: 5 * time.Second},
			MaxInlineOutputBytes:   32768,
			RedactEnvKeys:          []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"},
			ControlCLI: ControlCLIConfig{
				PolicyMode:                "allowlist",
				AllowedCLIs:               []string{"gh", "tea", "git"},
				AllowedGitGlobalFlags:     []string{"--no-pager", "-P", "--version", "-v", "--help", "-h"},
				AllowedGitSubcommands:     []string{},
				AllowedGHSubcommands:      []string{},
				AllowedTeaSubcommands:     []string{},
				ExtraDeniedGitFlags:       []string{},
				ExtraDeniedGitSubcommands: []string{},
			},
			Sandbox: SandboxConfig{
				Mode:         "landlock",
				ExtraROPaths: []string{},
				ExtraRWPaths: []string{},
				BlockTCP:     false,
			},
		},
		Credentials: CredentialsConfig{
			Gitea: map[string]GiteaCredentialsConfig{},
		},
		Subagent: SubagentConfig{
			Enabled:      false,
			Backend:      "pi",
			Runtime:      "docker",
			DockerBinary: "docker",
			Container: SubagentContainerConfig{
				NamePrefix: "workspace-mcp-subagent-pi",
				PidsLimit:  256,
				Memory:     "2g",
				CPUs:       "2.0",
			},
			Binary:                 "pi",
			APIKeyEnvs:             []string{},
			DefaultTimeout:         Duration{Duration: 30 * time.Minute},
			MaxTimeout:             Duration{Duration: time.Hour},
			IdleTTL:                Duration{Duration: time.Hour},
			ReviewEnabled:          true,
			DispatchEnabled:        true,
			DispatchExecModePrefer: "subagent",
			ReviewMaxDiffBytes:     DefaultReviewMaxDiffBytes,
			ReviewHTTP: SubagentReviewHTTPConfig{
				Enabled:         false,
				Path:            "/v1/review",
				MaxConcurrent:   2,
				RateLimitPerMin: 10,
			},
		},
		Logging: LoggingConfig{
			Level:            "info",
			TaskLogRetention: Duration{Duration: 168 * time.Hour},
		},
		Notifications: NotificationsConfig{
			Email: EmailNotificationConfig{
				Enabled:       false,
				SMTPPort:      587,
				PasswordEnv:   "WORKSPACE_MCP_SMTP_PASSWORD",
				SubjectPrefix: "[workspace-mcp]",
				OnStatuses:    []string{"completed", "failed", "timed_out"},
				SendTimeout:   Duration{Duration: 15 * time.Second},
			},
			Webhook: WebhookNotificationConfig{
				Enabled:    false,
				OnStatuses: []string{"completed", "failed", "timed_out"},
				Timeout:    Duration{Duration: 10 * time.Second},
			},
		},
	}
}

// Load reads configuration from a YAML or JSON file (if path is non-empty),
// applies environment variable overrides, and validates all security invariants.
func Load(path string) (*Config, error) {
	cfg := Default()
	var meta configLoadMeta
	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config file %q: %w", path, err)
		}
		loadedMeta, err := unmarshalConfigWithMeta(path, raw, cfg)
		if err != nil {
			return nil, fmt.Errorf("parse config file %q: %w", path, err)
		}
		meta = loadedMeta
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	clampDerivedBGWaitDefaults(cfg, meta)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing data in config")
	}
	return nil
}

type configLoadMeta struct {
	explicitMaxBGWaitTimeout     bool
	explicitDefaultBGWaitTimeout bool
}

func extractBGWaitMeta(root map[string]any) configLoadMeta {
	var meta configLoadMeta
	execRaw, ok := root["execution"]
	if !ok {
		return meta
	}
	execMap, ok := execRaw.(map[string]any)
	if !ok {
		return meta
	}
	_, meta.explicitMaxBGWaitTimeout = execMap["max_bg_wait_timeout"]
	_, meta.explicitDefaultBGWaitTimeout = execMap["default_bg_wait_timeout"]
	return meta
}

// clampDerivedBGWaitDefaults preserves backward compatibility for existing configs
// that set server.write_timeout <= 60s without explicitly configuring bg_wait timeouts.
func clampDerivedBGWaitDefaults(cfg *Config, meta configLoadMeta) {
	if cfg.Server.WriteTimeout.Duration <= 0 || meta.explicitMaxBGWaitTimeout {
		return
	}
	if cfg.Execution.MaxBGWaitTimeout.Duration >= cfg.Server.WriteTimeout.Duration {
		clamped := cfg.Server.WriteTimeout.Duration - time.Second
		if clamped <= 0 {
			clamped = cfg.Server.WriteTimeout.Duration / 2
		}
		if clamped > 0 {
			cfg.Execution.MaxBGWaitTimeout = Duration{Duration: clamped}
		}
	}
	if !meta.explicitDefaultBGWaitTimeout && cfg.Execution.DefaultBGWaitTimeout.Duration > cfg.Execution.MaxBGWaitTimeout.Duration {
		cfg.Execution.DefaultBGWaitTimeout = cfg.Execution.MaxBGWaitTimeout
	}
}

func unmarshalConfigWithMeta(path string, raw []byte, cfg *Config) (configLoadMeta, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		if err := decodeStrictJSON(raw, cfg); err != nil {
			return configLoadMeta{}, err
		}
		var rawMap map[string]any
		if err := json.Unmarshal(raw, &rawMap); err == nil {
			return extractBGWaitMeta(rawMap), nil
		}
		return configLoadMeta{}, nil
	}
	// Support the structured YAML subset used by config.example.yaml without external deps.
	parsed, err := parseSimpleYAML(string(raw))
	if err != nil {
		return configLoadMeta{}, err
	}
	meta := extractBGWaitMeta(parsed)
	jsonBytes, err := json.Marshal(parsed)
	if err != nil {
		return configLoadMeta{}, err
	}
	return meta, decodeStrictJSON(jsonBytes, cfg)
}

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

// Validate enforces configuration completeness and security invariants.
func (c *Config) Validate() error {
	host, _, err := net.SplitHostPort(c.Server.ListenAddr)
	if err != nil {
		return fmt.Errorf("invalid server.listen_addr %q: %w", c.Server.ListenAddr, err)
	}

	for _, rawProxy := range c.Server.TrustedProxies {
		entry := strings.TrimSpace(rawProxy)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, err := netip.ParsePrefix(entry); err != nil {
				return fmt.Errorf("invalid server.trusted_proxies CIDR %q: %w", entry, err)
			}
		} else if _, err := netip.ParseAddr(entry); err != nil {
			return fmt.Errorf("invalid server.trusted_proxies IP %q: %w", entry, err)
		}
	}
	if hdr := strings.TrimSpace(c.Server.ClientIPHeader); hdr != "" && strings.ContainsAny(hdr, "\r\n \t") {
		return fmt.Errorf("invalid server.client_ip_header %q", c.Server.ClientIPHeader)
	}
	for _, allowedHost := range c.Server.AllowedHosts {
		if err := validateAllowedHost(allowedHost); err != nil {
			return fmt.Errorf("invalid server.allowed_hosts entry %q: %w", allowedHost, err)
		}
	}

	authMode := strings.ToLower(strings.TrimSpace(c.Auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	switch authMode {
	case "cloudflare_access", "oauth", "both":
	default:
		return fmt.Errorf("invalid auth.mode %q (must be oauth, cloudflare_access, or both)", c.Auth.Mode)
	}

	if c.Auth.LocalDevBypass {
		if !isLoopbackHost(host) {
			return fmt.Errorf("auth.local_dev_bypass=true is only permitted on loopback listen_addr, got host %q", host)
		}
	} else {
		// Per-client RBAC policies under auth.oauth.builtin.clients are keyed by the
		// built-in OAuth client_id, which only the builtin provider propagates. Cloudflare
		// Access JWTs and external OAuth tokens have no built-in client_id, so RBAC would
		// silently fail open; reject that ambiguous configuration outright.
		oauthProvider := strings.ToLower(strings.TrimSpace(c.Auth.OAuth.Provider))
		if oauthProvider == "" {
			oauthProvider = "builtin"
		}
		if len(c.Auth.OAuth.Builtin.Clients) > 0 && (authMode != "oauth" || oauthProvider != "builtin") {
			return fmt.Errorf("auth.oauth.builtin.clients requires auth.mode=oauth and auth.oauth.provider=builtin (got mode=%q provider=%q); per-client RBAC is keyed by built-in client_id and cannot be enforced for Cloudflare Access or external OAuth tokens", authMode, oauthProvider)
		}
		if authMode == "cloudflare_access" || authMode == "both" {
			domain := strings.TrimSpace(c.Auth.CloudflareAccess.TeamDomain)
			aud := strings.TrimSpace(c.Auth.CloudflareAccess.Audience)
			if domain == "" || !strings.HasPrefix(domain, "https://") {
				return errors.New("auth.cloudflare_access.team_domain must be an https:// URL when cloudflare_access auth is enabled")
			}
			if aud == "" {
				return errors.New("auth.cloudflare_access.audience is required when cloudflare_access auth is enabled")
			}
		}
		if authMode == "oauth" || authMode == "both" {
			if err := validateOAuthConfig(c.Auth.OAuth); err != nil {
				return err
			}
		}
	}

	if strings.TrimSpace(c.Workspace.Root) == "" {
		return errors.New("workspace.root is required")
	}
	for _, rawProj := range c.Workspace.AllowedProjects {
		if err := validateAllowedProjectEntry(rawProj); err != nil {
			return fmt.Errorf("invalid workspace.allowed_projects entry %q: %w", rawProj, err)
		}
	}
	for _, allowedHost := range c.Workspace.AllowedCloneHosts {
		if err := validateAllowedHost(allowedHost); err != nil {
			return fmt.Errorf("invalid workspace.allowed_clone_hosts entry %q: %w", allowedHost, err)
		}
	}
	for alias, targetHost := range c.Workspace.HostAliases {
		trimmedAlias := strings.TrimSpace(alias)
		if trimmedAlias == "" || strings.ContainsAny(trimmedAlias, "./\\ \t\r\n:") {
			return fmt.Errorf("invalid workspace.host_aliases key %q (must be a non-empty dot-free identifier)", alias)
		}
		if err := validateAllowedHost(targetHost); err != nil {
			return fmt.Errorf("invalid workspace.host_aliases[%q] host %q: %w", alias, targetHost, err)
		}
	}

	if err := validateAssetsConfig(c.Assets, c.Workspace.Root); err != nil {
		return err
	}
	if err := validatePreviewConfig(c.Preview, c.Auth.OAuth.PublicURL, c.Auth.LocalDevBypass); err != nil {
		return err
	}

	if !isValidRuntimeMode(c.Runtime.DefaultMode) {
		return fmt.Errorf("invalid runtime.default_mode %q (must be auto, direct, or devcontainer)", c.Runtime.DefaultMode)
	}
	if c.Runtime.DevContainerIdleTTL.Duration < 0 {
		return errors.New("runtime.devcontainer_idle_ttl cannot be negative")
	}
	if c.Runtime.DevContainerIdleTTL.Duration > 0 && c.Runtime.DevContainerIdleTTL.Duration < time.Hour {
		return errors.New("runtime.devcontainer_idle_ttl must be 0s (disabled) or at least 1h")
	}
	for proj, ov := range c.Runtime.ProjectOverrides {
		if !isValidRuntimeMode(ov.Mode) {
			return fmt.Errorf("invalid runtime.project_overrides[%q].mode %q", proj, ov.Mode)
		}
	}

	if c.Execution.DefaultSyncTimeout.Duration <= 0 || c.Execution.MaxSyncTimeout.Duration <= 0 {
		return errors.New("execution sync timeouts must be positive")
	}
	if c.Execution.DefaultSyncTimeout.Duration > c.Execution.MaxSyncTimeout.Duration {
		return errors.New("execution.default_sync_timeout cannot exceed execution.max_sync_timeout")
	}
	if c.Execution.MaxBGTasks <= 0 {
		return errors.New("execution.max_bg_tasks must be positive")
	}
	if c.Execution.BGTaskRetention.Duration < 0 {
		return errors.New("execution.bg_task_retention cannot be negative")
	}
	if err := validateServerEndpointPaths(c.Server); err != nil {
		return err
	}
	if c.Execution.MaxRetainedBGTasks <= 0 {
		return errors.New("execution.max_retained_bg_tasks must be positive")
	}
	if c.Execution.DefaultBGTimeout.Duration <= 0 || c.Execution.MaxBGTimeout.Duration <= 0 {
		return errors.New("execution background timeouts must be positive")
	}
	if c.Execution.DefaultBGTimeout.Duration > c.Execution.MaxBGTimeout.Duration {
		return errors.New("execution.default_bg_timeout cannot exceed execution.max_bg_timeout")
	}
	if c.Execution.DefaultBGWaitTimeout.Duration <= 0 || c.Execution.MaxBGWaitTimeout.Duration <= 0 {
		return errors.New("execution bg wait timeouts must be positive")
	}
	if c.Execution.DefaultBGWaitTimeout.Duration > c.Execution.MaxBGWaitTimeout.Duration {
		return errors.New("execution.default_bg_wait_timeout cannot exceed execution.max_bg_wait_timeout")
	}
	if c.Server.ReadTimeout.Duration < 0 || c.Server.WriteTimeout.Duration < 0 || c.Server.IdleTimeout.Duration < 0 {
		return errors.New("server.read_timeout, server.write_timeout, and server.idle_timeout cannot be negative")
	}
	if c.Server.WriteTimeout.Duration > 0 && c.Execution.MaxBGWaitTimeout.Duration >= c.Server.WriteTimeout.Duration {
		return errors.New("execution.max_bg_wait_timeout must be less than server.write_timeout")
	}
	if c.Execution.BGWaitProgressInterval.Duration <= 0 {
		return errors.New("execution.bg_wait_progress_interval must be positive")
	}
	if c.Execution.MaxInlineOutputBytes <= 0 {
		return errors.New("execution.max_inline_output_bytes must be positive")
	}
	if err := validateControlCLIConfig(c.Execution.ControlCLI); err != nil {
		return err
	}
	sandboxMode := strings.ToLower(strings.TrimSpace(c.Execution.Sandbox.Mode))
	switch sandboxMode {
	case "", "landlock", "auto", "off":
	default:
		return fmt.Errorf("invalid execution.sandbox.mode %q (must be landlock, auto, or off)", c.Execution.Sandbox.Mode)
	}
	if c.Execution.Sandbox.BlockTCP && sandboxMode == "off" {
		return errors.New("execution.sandbox.block_tcp cannot be enabled when execution.sandbox.mode is \"off\"")
	}
	for _, p := range c.Execution.Sandbox.ExtraROPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" && !filepath.IsAbs(trimmed) {
			return fmt.Errorf("execution.sandbox.extra_ro_paths entry %q must be an absolute path", p)
		}
	}
	for _, p := range c.Execution.Sandbox.ExtraRWPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" && !filepath.IsAbs(trimmed) {
			return fmt.Errorf("execution.sandbox.extra_rw_paths entry %q must be an absolute path", p)
		}
	}
	if err := validateCredentialsConfig(c.Credentials); err != nil {
		return err
	}
	if err := validateSubagentConfig(c.Subagent, c.Server); err != nil {
		return err
	}
	if c.Logging.TaskLogRetention.Duration < 0 {
		return errors.New("logging.task_log_retention cannot be negative")
	}

	if err := validateEmailNotification(c.Notifications.Email); err != nil {
		return err
	}
	if err := validateWebhookNotification(c.Notifications.Webhook); err != nil {
		return err
	}

	return nil
}

func evalSymlinksBestEffort(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	prefix := p
	var suffix []string
	for {
		if resolved, err := filepath.EvalSymlinks(prefix); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return resolved
		}
		parent := filepath.Dir(prefix)
		if parent == prefix {
			break
		}
		suffix = append(suffix, filepath.Base(prefix))
		prefix = parent
	}
	return p
}

func pathsOverlap(a, b string) bool {
	cleanA := filepath.Clean(a)
	if absA, err := filepath.Abs(cleanA); err == nil {
		cleanA = absA
	}
	cleanA = evalSymlinksBestEffort(cleanA)
	cleanB := filepath.Clean(b)
	if absB, err := filepath.Abs(cleanB); err == nil {
		cleanB = absB
	}
	cleanB = evalSymlinksBestEffort(cleanB)
	isWithin := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		if err != nil {
			return false
		}
		return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
	}
	return isWithin(cleanA, cleanB) || isWithin(cleanB, cleanA)
}

func validateAssetsConfig(a AssetsConfig, workspaceRoot string) error {
	if a.MaxImportBytes <= 0 {
		return errors.New("assets.max_import_bytes must be positive")
	}
	if a.MaxExportBytes <= 0 {
		return errors.New("assets.max_export_bytes must be positive")
	}
	inbox := strings.TrimSpace(a.InboxDir)
	outbox := strings.TrimSpace(a.OutboxDir)
	if inbox != "" && outbox != "" && pathsOverlap(inbox, outbox) {
		return errors.New("assets.outbox_dir must be distinct from and non-overlapping with assets.inbox_dir to preserve read-only inbox isolation")
	}
	if wsRoot := strings.TrimSpace(workspaceRoot); wsRoot != "" {
		if inbox != "" && pathsOverlap(inbox, wsRoot) {
			return errors.New("assets.inbox_dir must not overlap workspace.root to preserve project isolation")
		}
		if outbox != "" && pathsOverlap(outbox, wsRoot) {
			return errors.New("assets.outbox_dir must not overlap workspace.root to preserve project isolation")
		}
	}

	syncURL := strings.TrimSpace(a.SyncURL)
	syncStatusURL := strings.TrimSpace(a.SyncStatusURL)
	if syncURL == "" {
		if syncStatusURL != "" {
			return errors.New("assets.sync_url is required when assets.sync_status_url is configured")
		}
	} else {
		if inbox == "" {
			return errors.New("assets.inbox_dir is required when assets.sync_url is configured")
		}
		if err := validateHTTPTargetURL(syncURL, "assets.sync_url"); err != nil {
			return err
		}
		if syncStatusURL != "" {
			if err := validateHTTPTargetURL(syncStatusURL, "assets.sync_status_url"); err != nil {
				return err
			}
		}
		if a.SyncTimeout.Duration <= 0 || a.SyncTimeout.Duration > 2*time.Minute {
			return errors.New("assets.sync_timeout must be between 1ns and 2m")
		}
		if payload := strings.TrimSpace(a.SyncPayload); payload != "" && !json.Valid([]byte(payload)) {
			return errors.New("assets.sync_payload must be valid JSON")
		}
		hasBasic := strings.TrimSpace(a.SyncBasicAuthUser) != ""
		hasBearer := strings.TrimSpace(a.SyncBearerTokenEnv) != ""
		if hasBasic && hasBearer {
			return errors.New("assets.sync_basic_auth_user and assets.sync_bearer_token_env cannot both be set")
		}
		if err := validateEnvVarName(a.SyncBasicAuthPassEnv, "assets.sync_basic_auth_password_env", hasBasic); err != nil {
			if hasBasic && strings.TrimSpace(a.SyncBasicAuthPassEnv) == "" {
				return errors.New("assets.sync_basic_auth_password_env is required when assets.sync_basic_auth_user is set")
			}
			return err
		}
		if err := validateEnvVarName(a.SyncBearerTokenEnv, "assets.sync_bearer_token_env", false); err != nil {
			return err
		}
	}

	outboxSyncURL := strings.TrimSpace(a.OutboxSyncURL)
	outboxSyncStatusURL := strings.TrimSpace(a.OutboxSyncStatusURL)
	if outboxSyncURL == "" {
		if outboxSyncStatusURL != "" {
			return errors.New("assets.outbox_sync_url is required when assets.outbox_sync_status_url is configured")
		}
	} else {
		if outbox == "" {
			return errors.New("assets.outbox_dir is required when assets.outbox_sync_url is configured")
		}
		if err := validateHTTPTargetURL(outboxSyncURL, "assets.outbox_sync_url"); err != nil {
			return err
		}
		if outboxSyncStatusURL != "" {
			if err := validateHTTPTargetURL(outboxSyncStatusURL, "assets.outbox_sync_status_url"); err != nil {
				return err
			}
		}
		if a.OutboxSyncTimeout.Duration <= 0 || a.OutboxSyncTimeout.Duration > 2*time.Minute {
			return errors.New("assets.outbox_sync_timeout must be between 1ns and 2m")
		}
		if payload := strings.TrimSpace(a.OutboxSyncPayload); payload != "" && !json.Valid([]byte(payload)) {
			return errors.New("assets.outbox_sync_payload must be valid JSON")
		}
		hasBasic := strings.TrimSpace(a.OutboxSyncBasicAuthUser) != ""
		hasBearer := strings.TrimSpace(a.OutboxSyncBearerTokenEnv) != ""
		if hasBasic && hasBearer {
			return errors.New("assets.outbox_sync_basic_auth_user and assets.outbox_sync_bearer_token_env cannot both be set")
		}
		if err := validateEnvVarName(a.OutboxSyncBasicAuthPassEnv, "assets.outbox_sync_basic_auth_password_env", hasBasic); err != nil {
			if hasBasic && strings.TrimSpace(a.OutboxSyncBasicAuthPassEnv) == "" {
				return errors.New("assets.outbox_sync_basic_auth_password_env is required when assets.outbox_sync_basic_auth_user is set")
			}
			return err
		}
		if err := validateEnvVarName(a.OutboxSyncBearerTokenEnv, "assets.outbox_sync_bearer_token_env", false); err != nil {
			return err
		}
	}
	return nil
}

// MaxPreviewFileBytes bounds preview.max_file_bytes below Redis/Valkey's 256 MiB bulk-string
// limit (proto-max-bulk-len) with headroom for JSON envelope metadata.
const MaxPreviewFileBytes = 256*1024*1024 - 128*1024

func validatePreviewConfig(p PreviewConfig, oauthPublicURL string, localDevBypass bool) error {
	if p.MaxFileBytes <= 0 {
		return errors.New("preview.max_file_bytes must be positive")
	}
	//Why: Prevent oversized preview payloads from exceeding Valkey/Redis bulk-string limits or exhausting memory.
	if p.MaxFileBytes > MaxPreviewFileBytes {
		return fmt.Errorf("preview.max_file_bytes cannot exceed %d bytes", MaxPreviewFileBytes)
	}
	if p.DefaultTTL.Duration <= 0 || p.MaxTTL.Duration <= 0 {
		return errors.New("preview.default_ttl and preview.max_ttl must be positive")
	}
	if p.DefaultTTL.Duration > p.MaxTTL.Duration {
		return errors.New("preview.default_ttl cannot exceed preview.max_ttl")
	}
	if p.MaxTTL.Duration > 24*time.Hour {
		return errors.New("preview.max_ttl cannot exceed 24h")
	}
	if p.DialTimeout.Duration <= 0 || p.IOTimeout.Duration <= 0 {
		return errors.New("preview.dial_timeout and preview.io_timeout must be positive")
	}
	if err := validateEnvVarName(p.RedisPasswordEnv, "preview.redis_password_env", false); err != nil {
		return err
	}
	if err := validateEnvVarName(p.SigningSecretEnv, "preview.signing_secret_env", false); err != nil {
		return err
	}

	redisURL := strings.TrimSpace(p.RedisURL)
	if redisURL == "" {
		return nil
	}
	for i := 0; i < len(redisURL); i++ {
		c := redisURL[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("preview.redis_url contains invalid control or whitespace characters")
		}
	}
	u, err := url.Parse(redisURL)
	if err != nil || (!strings.EqualFold(u.Scheme, "redis") && !strings.EqualFold(u.Scheme, "rediss")) || strings.TrimSpace(u.Hostname()) == "" {
		return errors.New("preview.redis_url must be a valid redis:// or rediss:// URL")
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return errors.New("preview.redis_url must not contain an embedded password; use preview.redis_password_env instead")
		}
	}
	if dbPath := strings.TrimPrefix(strings.TrimSpace(u.Path), "/"); dbPath != "" {
		if dbIdx, convErr := strconv.Atoi(dbPath); convErr != nil || dbIdx < 0 {
			return fmt.Errorf("preview.redis_url has invalid database index %q", dbPath)
		}
	}

	effectivePublicURL := strings.TrimSpace(p.PublicURL)
	if effectivePublicURL == "" {
		effectivePublicURL = strings.TrimSpace(oauthPublicURL)
	}
	if effectivePublicURL == "" {
		return errors.New("preview.public_url (or auth.oauth.public_url) is required when preview.redis_url is configured")
	}
	pub, err := url.Parse(effectivePublicURL)
	if err != nil || strings.TrimSpace(pub.Host) == "" {
		return errors.New("preview.public_url must be a valid URL")
	}
	if pub.User != nil || pub.RawQuery != "" || pub.Fragment != "" {
		return errors.New("preview.public_url must not contain userinfo, query parameters, or fragments")
	}
	if !strings.EqualFold(pub.Scheme, "https") {
		if !localDevBypass || !strings.EqualFold(pub.Scheme, "http") || !isLoopbackHost(pub.Hostname()) {
			return errors.New("preview.public_url must use https:// (http:// is only permitted on loopback with auth.local_dev_bypass=true)")
		}
	}
	return nil
}

func validateAllowedHost(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("host entry cannot be empty")
	}
	if strings.ContainsAny(trimmed, "/\\ \t\r\n") || strings.Contains(trimmed, "://") {
		return errors.New("must be a bare hostname or host:port without scheme or path")
	}
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		if strings.TrimSpace(h) == "" || strings.TrimSpace(p) == "" {
			return errors.New("invalid host:port")
		}
		port, parseErr := strconv.ParseUint(p, 10, 16)
		if parseErr != nil || port == 0 {
			return fmt.Errorf("invalid port %q in host:port (must be 1-65535)", p)
		}
		return nil
	}
	if strings.Contains(trimmed, ":") {
		// Reject unbracketed IPv6 or malformed colons
		if ip := net.ParseIP(trimmed); ip == nil {
			return errors.New("invalid host:port syntax")
		}
	}
	return nil
}

func validateOAuthConfig(o OAuthConfig) error {
	if err := validateHTTPSURL(o.PublicURL, "auth.oauth.public_url"); err != nil {
		return err
	}

	provider := strings.ToLower(strings.TrimSpace(o.Provider))
	if provider == "" {
		provider = "builtin"
	}

	switch provider {
	case "builtin":
		return validateBuiltinOAuthConfig(o.Builtin)
	case "external":
		return validateExternalOAuthConfig(o)
	default:
		return fmt.Errorf("invalid auth.oauth.provider %q (must be builtin or external)", o.Provider)
	}
}

func validateBuiltinOAuthConfig(b BuiltinOAuthConfig) error {
	if err := validateEnvVarName(b.AdminPasswordEnv, "auth.oauth.builtin.admin_password_env", true); err != nil {
		return err
	}
	if err := validateEnvVarName(b.SigningSecretEnv, "auth.oauth.builtin.signing_secret_env", false); err != nil {
		return err
	}

	globalRedirects, err := validateRedirectAllowlists(b.AllowedRedirectURIs, b.AllowedRedirectURIPrefixes, "auth.oauth.builtin")
	if err != nil {
		return err
	}

	if len(b.Clients) > 0 {
		for rawID, c := range b.Clients {
			clientID := strings.TrimSpace(rawID)
			//Why: Reject leading/trailing whitespace in map keys because main.go registers raw keys
			// while RBAC/OAuth lookups normalize trimmed IDs, which would silently fail closed.
			if clientID == "" || clientID != rawID || strings.ContainsAny(clientID, " \t\r\n") {
				return fmt.Errorf("invalid auth.oauth.builtin.clients key %q (must be a non-empty identifier without whitespace)", rawID)
			}
			fieldPrefix := fmt.Sprintf("auth.oauth.builtin.clients[%q]", clientID)
			if err := validateEnvVarName(c.ClientSecretEnv, fieldPrefix+".client_secret_env", false); err != nil {
				return err
			}
			clientRedirects, err := validateRedirectAllowlists(c.AllowedRedirectURIs, c.AllowedRedirectURIPrefixes, fieldPrefix)
			if err != nil {
				return err
			}
			if clientRedirects == 0 && globalRedirects == 0 {
				return fmt.Errorf("%s requires at least one redirect URI or prefix (either on the client or at auth.oauth.builtin level)", fieldPrefix)
			}
			if err := validateClientRBACConfig(c, fieldPrefix); err != nil {
				return err
			}
		}
		if err := validateSingleWriteClient(b.Clients); err != nil {
			return err
		}
	} else {
		clientID := strings.TrimSpace(b.ClientID)
		if clientID == "" || strings.ContainsAny(clientID, " \t\r\n") {
			return errors.New("auth.oauth.builtin.client_id must be a non-empty identifier without whitespace")
		}
		if err := validateEnvVarName(b.ClientSecretEnv, "auth.oauth.builtin.client_secret_env", false); err != nil {
			return err
		}
		if globalRedirects == 0 {
			return errors.New("auth.oauth.builtin requires at least one entry in allowed_redirect_uris or allowed_redirect_uri_prefixes")
		}
	}

	if b.AccessTokenTTL.Duration <= 0 || b.AccessTokenTTL.Duration > 24*time.Hour {
		return errors.New("auth.oauth.builtin.access_token_ttl must be between 1ns and 24h")
	}
	if b.RefreshTokenTTL.Duration <= 0 || b.RefreshTokenTTL.Duration > 365*24*time.Hour {
		return errors.New("auth.oauth.builtin.refresh_token_ttl must be between 1ns and 8760h")
	}
	if b.RefreshTokenTTL.Duration < b.AccessTokenTTL.Duration {
		return errors.New("auth.oauth.builtin.refresh_token_ttl cannot be shorter than access_token_ttl")
	}
	return nil
}

func validateRedirectAllowlists(uris, prefixes []string, fieldPrefix string) (int, error) {
	valid := 0
	for _, uri := range uris {
		if strings.TrimSpace(uri) == "" {
			continue
		}
		if err := validateRedirectURI(uri); err != nil {
			return 0, fmt.Errorf("invalid %s.allowed_redirect_uris entry %q: %w", fieldPrefix, uri, err)
		}
		valid++
	}
	for _, prefix := range prefixes {
		if strings.TrimSpace(prefix) == "" {
			continue
		}
		if err := validateRedirectURIPrefix(prefix); err != nil {
			return 0, fmt.Errorf("invalid %s.allowed_redirect_uri_prefixes entry %q: %w", fieldPrefix, prefix, err)
		}
		valid++
	}
	return valid, nil
}

func validateExternalOAuthConfig(o OAuthConfig) error {
	if err := validateHTTPSURL(o.Issuer, "auth.oauth.issuer"); err != nil {
		return err
	}
	if strings.TrimSpace(o.JWKSURL) != "" {
		if err := validateHTTPSURL(o.JWKSURL, "auth.oauth.jwks_url"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.UserInfoURL) != "" {
		if err := validateHTTPSURL(o.UserInfoURL, "auth.oauth.userinfo_url"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.TokenInfoURL) != "" {
		if err := validateHTTPSURL(o.TokenInfoURL, "auth.oauth.tokeninfo_url"); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(o.OpaqueTokenMode)) {
	case "", "auto", "userinfo", "off":
	default:
		return fmt.Errorf("invalid auth.oauth.opaque_token_mode %q (must be auto, userinfo, or off)", o.OpaqueTokenMode)
	}
	if o.OpaqueCacheTTL.Duration < 0 || o.OpaqueCacheTTL.Duration > 5*time.Minute {
		return errors.New("auth.oauth.opaque_cache_ttl must be between 0s and 5m")
	}
	if strings.TrimSpace(o.Audience) == "" {
		return errors.New("auth.oauth.audience is required when external oauth auth is enabled")
	}
	hasSubject := false
	for _, s := range o.AllowedSubjects {
		if strings.TrimSpace(s) != "" {
			hasSubject = true
			break
		}
	}
	hasEmail := false
	for _, e := range o.AllowedEmails {
		if strings.TrimSpace(e) != "" {
			hasEmail = true
			break
		}
	}
	if !hasSubject && !hasEmail {
		return errors.New("auth.oauth requires at least one entry in allowed_emails or allowed_subjects to prevent unauthorized access")
	}
	return nil
}

func validateEnvVarName(raw, field string, required bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	//Why: Reject '=' and all ASCII control/whitespace bytes (including NUL) so YAML/JSON
	// configs cannot smuggle non-printable bytes into environment variable lookups.
	for i := 0; i < len(trimmed); i++ {
		if c := trimmed[i]; c <= 0x20 || c == 0x7f || c == '=' {
			return fmt.Errorf("%s must be a valid environment variable name (do not put raw secrets in config)", field)
		}
	}
	return nil
}

func validateRedirectURI(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("redirect URI cannot be empty")
	}
	if strings.Contains(trimmed, "*") {
		return errors.New("wildcard redirect URIs are forbidden; specify exact URIs")
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return errors.New("contains invalid characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || strings.TrimSpace(u.Host) == "" {
		return errors.New("must be a valid absolute URI")
	}
	if u.User != nil {
		return errors.New("must not contain embedded userinfo credentials")
	}
	if u.Fragment != "" {
		return errors.New("must not contain URL fragments")
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	// Permit plain http:// only for loopback callbacks (RFC 8252 native/local dev clients).
	if strings.EqualFold(u.Scheme, "http") && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return errors.New("must use https:// (or http:// on loopback only)")
}

func validateRedirectURIPrefix(raw string) error {
	if err := validateRedirectURI(raw); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return errors.New("must be a valid absolute URI prefix")
	}
	if u.RawQuery != "" {
		return errors.New("prefix must not contain query parameters")
	}
	if !strings.HasPrefix(u.Path, "/") || !strings.HasSuffix(u.Path, "/") || u.Path == "/" {
		return errors.New("prefix must include a non-root path ending with '/' (e.g. https://host/r/)")
	}
	if strings.Contains(u.Path, "//") || strings.Contains(u.Path, "..") {
		return errors.New("prefix path must not contain '..' or '//'")
	}
	return nil
}

func validateHTTPSURL(raw, field string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s is required when oauth auth is enabled", field)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return fmt.Errorf("%s contains invalid characters", field)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%s must be a valid https:// URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain embedded credentials", field)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s must not contain query parameters or fragments", field)
	}
	return nil
}

func validateControlCLIConfig(cc ControlCLIConfig) error {
	mode := strings.TrimSpace(cc.PolicyMode)
	switch mode {
	case "", "allowlist", "denylist":
	default:
		return fmt.Errorf("invalid execution.control_cli.policy_mode %q (must be allowlist or denylist)", cc.PolicyMode)
	}
	for _, cli := range cc.AllowedCLIs {
		trimmed := strings.TrimSpace(cli)
		if trimmed == "" || strings.ContainsAny(trimmed, "/\\ \t\r\n") {
			return fmt.Errorf("invalid execution.control_cli.allowed_clis entry %q (must be a bare binary name)", cli)
		}
	}
	if err := validateGitCommitPolicyConfig(cc.GitCommitPolicy); err != nil {
		return err
	}
	for _, p := range cc.ForgeWorkflow.ExemptPrefixes {
		if strings.TrimSpace(p) == "" || containsCRLF(p) {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.exempt_prefixes entry %q (must be non-empty single-line prefix)", p)
		}
	}
	if td := strings.TrimSpace(cc.ForgeWorkflow.TemplateDir); td != "" {
		if containsCRLF(td) || strings.ContainsRune(td, 0) || filepath.IsAbs(td) {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.template_dir %q (must be a relative path inside the repository)", cc.ForgeWorkflow.TemplateDir)
		}
		if strings.Contains(td, "..") {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.template_dir %q (must not contain '..')", cc.ForgeWorkflow.TemplateDir)
		}
		cleanTD := filepath.ToSlash(filepath.Clean(td))
		if cleanTD == ".." || strings.HasPrefix(cleanTD, "../") {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.template_dir %q (must not escape repository root)", cc.ForgeWorkflow.TemplateDir)
		}
	}
	return nil
}

func validateGitCommitPolicyConfig(gcp GitCommitPolicyConfig) error {
	if containsCRLF(gcp.DocsReviewedTrailer) {
		return errors.New("execution.control_cli.git_commit_policy.docs_reviewed_trailer cannot contain CR or LF characters")
	}
	for _, p := range gcp.AllowedBranchPrefixes {
		if strings.TrimSpace(p) == "" || containsCRLF(p) {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.allowed_branch_prefixes entry %q", p)
		}
	}
	for _, g := range gcp.PublicSurfaceGlobs {
		if err := validateRolePathGlob(g, true); err != nil {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.public_surface_globs entry %q: %w", g, err)
		}
	}
	for _, g := range gcp.DocGlobs {
		if err := validateRolePathGlob(g, true); err != nil {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.doc_globs entry %q: %w", g, err)
		}
	}
	for projKey, override := range gcp.Projects {
		if err := validateAllowedProjectEntry(projKey); err != nil {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects key %q: %w", projKey, err)
		}
		if containsCRLF(override.DocsReviewedTrailer) {
			return fmt.Errorf("execution.control_cli.git_commit_policy.projects[%q].docs_reviewed_trailer cannot contain CR or LF characters", projKey)
		}
		for _, p := range override.AllowedBranchPrefixes {
			if strings.TrimSpace(p) == "" || containsCRLF(p) {
				return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects[%q].allowed_branch_prefixes entry %q", projKey, p)
			}
		}
		for _, g := range override.PublicSurfaceGlobs {
			if err := validateRolePathGlob(g, true); err != nil {
				return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects[%q].public_surface_globs entry %q: %w", projKey, g, err)
			}
		}
		for _, g := range override.DocGlobs {
			if err := validateRolePathGlob(g, true); err != nil {
				return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects[%q].doc_globs entry %q: %w", projKey, g, err)
			}
		}
	}
	return nil
}

func validateEmailNotification(e EmailNotificationConfig) error {
	if !e.Enabled {
		return nil
	}
	if strings.TrimSpace(e.SMTPHost) == "" {
		return errors.New("notifications.email.smtp_host is required when email notifications are enabled")
	}
	if e.SMTPPort <= 0 || e.SMTPPort > 65535 {
		return fmt.Errorf("invalid notifications.email.smtp_port %d", e.SMTPPort)
	}
	if strings.TrimSpace(e.From) == "" || containsCRLF(e.From) {
		return errors.New("notifications.email.from must be a valid single-line address")
	}
	if len(e.To) == 0 {
		return errors.New("notifications.email.to requires at least one recipient when email notifications are enabled")
	}
	for _, rcpt := range e.To {
		if strings.TrimSpace(rcpt) == "" || containsCRLF(rcpt) {
			return fmt.Errorf("invalid notifications.email.to entry %q", rcpt)
		}
	}
	if containsCRLF(e.SubjectPrefix) {
		return errors.New("notifications.email.subject_prefix cannot contain CR or LF characters")
	}
	needPass := strings.TrimSpace(e.Username) != ""
	if err := validateEnvVarName(e.PasswordEnv, "notifications.email.password_env", needPass); err != nil {
		if needPass && strings.TrimSpace(e.PasswordEnv) == "" {
			return errors.New("notifications.email.password_env is required when notifications.email.username is set")
		}
		return err
	}
	if e.SendTimeout.Duration <= 0 {
		return errors.New("notifications.email.send_timeout must be positive")
	}
	for _, st := range e.OnStatuses {
		switch strings.ToLower(strings.TrimSpace(st)) {
		case "completed", "failed", "killed", "timed_out":
		default:
			return fmt.Errorf("invalid notifications.email.on_statuses entry %q", st)
		}
	}
	return nil
}

func validateWebhookNotification(w WebhookNotificationConfig) error {
	if !w.Enabled {
		return nil
	}
	rawURL := strings.TrimSpace(w.URL)
	if rawURL == "" {
		return errors.New("notifications.webhook.url is required when webhook notifications are enabled")
	}
	for i := 0; i < len(rawURL); i++ {
		c := rawURL[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("notifications.webhook.url contains invalid control or whitespace characters")
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return errors.New("notifications.webhook.url must be a valid http:// or https:// URL")
	}
	if u.User != nil {
		return errors.New("notifications.webhook.url must not contain embedded credentials; use bearer_token_env or secret_env instead")
	}
	if w.Timeout.Duration <= 0 || w.Timeout.Duration > 2*time.Minute {
		return errors.New("notifications.webhook.timeout must be between 1ns and 2m")
	}
	if err := validateEnvVarName(w.BearerTokenEnv, "notifications.webhook.bearer_token_env", false); err != nil {
		return err
	}
	if err := validateEnvVarName(w.SecretEnv, "notifications.webhook.secret_env", false); err != nil {
		return err
	}
	for _, st := range w.OnStatuses {
		switch strings.ToLower(strings.TrimSpace(st)) {
		case "completed", "failed", "killed", "timed_out":
		default:
			return fmt.Errorf("invalid notifications.webhook.on_statuses entry %q", st)
		}
	}
	return nil
}

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isValidRuntimeMode(mode string) bool {
	switch mode {
	case "auto", "direct", "devcontainer":
		return true
	default:
		return false
	}
}

// parseSimpleYAML parses the indented YAML mapping/list subset used by workspace-mcp config files.
func parseSimpleYAML(input string) (map[string]any, error) {
	lines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	root := map[string]any{}

	type frame struct {
		indent int
		m      map[string]any
		list   *[]any
		key    string
		parent map[string]any
	}
	stack := []frame{{indent: -1, m: root}}

	for lineNo := 0; lineNo < len(lines); lineNo++ {
		rawLine := lines[lineNo]
		line := stripYAMLComment(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if hasLeadingTab(line) {
			return nil, fmt.Errorf("line %d: tab indentation is not supported in YAML config (use spaces)", lineNo+1)
		}
		indent := countLeadingSpaces(line)
		trimmed := strings.TrimSpace(line)

		isListItem := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		for len(stack) > 1 {
			cur := stack[len(stack)-1]
			if indent < cur.indent {
				stack = stack[:len(stack)-1]
				continue
			}
			if indent == cur.indent {
				// YAML allows block sequences at the same indentation level as their
				// parent mapping key (e.g. items: followed by - a).
				if isListItem && (cur.list != nil || (cur.parent != nil && len(cur.m) == 0)) {
					break
				}
				stack = stack[:len(stack)-1]
				continue
			}
			break
		}
		top := &stack[len(stack)-1]

		if isListItem {
			valStr := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			val := parseYAMLScalar(valStr)
			if top.list == nil {
				// Convert previously created empty placeholder map on parent into a slice.
				if top.parent == nil || top.key == "" {
					return nil, fmt.Errorf("line %d: unexpected list item", lineNo+1)
				}
				s := []any{val}
				top.parent[top.key] = s
				top.list = &s
				top.m = nil
			} else {
				*top.list = append(*top.list, val)
				top.parent[top.key] = *top.list
			}
			continue
		}

		key, valPart, ok := splitYAMLKeyValue(trimmed)
		if !ok || key == "" {
			return nil, fmt.Errorf("line %d: expected key: value", lineNo+1)
		}

		if top.m == nil {
			return nil, fmt.Errorf("line %d: cannot add key %q inside list", lineNo+1, key)
		}

		switch valPart {
		case "|", "|-":
			blockVal, nextIdx := parseYAMLLiteralBlock(lines, lineNo+1, indent, valPart == "|")
			top.m[key] = blockVal
			lineNo = nextIdx - 1
		case "":
			child := map[string]any{}
			top.m[key] = child
			stack = append(stack, frame{indent: indent, m: child, key: key, parent: top.m})
		default:
			top.m[key] = parseYAMLScalar(valPart)
		}
	}

	return root, nil
}

func splitYAMLKeyValue(trimmed string) (string, string, bool) {
	if len(trimmed) == 0 {
		return "", "", false
	}
	if trimmed[0] == '"' || trimmed[0] == '\'' {
		quote := trimmed[0]
		end := -1
		for i := 1; i < len(trimmed); i++ {
			if quote == '"' && trimmed[i] == '\\' && i+1 < len(trimmed) {
				i++
				continue
			}
			if trimmed[i] == quote {
				end = i
				break
			}
		}
		if end <= 0 {
			return "", "", false
		}
		rest := strings.TrimSpace(trimmed[end+1:])
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		rawKey := trimmed[:end+1]
		key := trimmed[1:end]
		if quote == '"' {
			if unq, err := strconv.Unquote(rawKey); err == nil {
				key = unq
			}
		}
		return strings.TrimSpace(key), strings.TrimSpace(rest[1:]), true
	}
	// Prefer ':' at end of line or followed by whitespace (supports unquoted host:port: keys).
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == ':' && (i+1 == len(trimmed) || trimmed[i+1] == ' ' || trimmed[i+1] == '\t') {
			return strings.TrimSpace(trimmed[:i]), strings.TrimSpace(trimmed[i+1:]), i > 0
		}
	}
	colonIdx := strings.IndexByte(trimmed, ':')
	if colonIdx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(trimmed[:colonIdx]), strings.TrimSpace(trimmed[colonIdx+1:]), true
}

func parseYAMLLiteralBlock(lines []string, startIdx, parentIndent int, keepTrailingNewline bool) (string, int) {
	blockIndent := -1
	var collected []string
	i := startIdx
	for ; i < len(lines); i++ {
		raw := strings.TrimSuffix(lines[i], "\r")
		if strings.TrimSpace(raw) == "" {
			collected = append(collected, "")
			continue
		}
		ind := countLeadingSpaces(raw)
		if ind <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = ind
		}
		strip := blockIndent
		if ind < strip {
			strip = ind
		}
		collected = append(collected, raw[strip:])
	}
	for len(collected) > 0 && collected[len(collected)-1] == "" {
		collected = collected[:len(collected)-1]
	}
	if len(collected) == 0 {
		return "", i
	}
	out := strings.Join(collected, "\n")
	if keepTrailingNewline {
		out += "\n"
	}
	return out, i
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		if inDouble && line[i] == '\\' && i+1 < len(line) {
			i++
			continue
		}
		switch line[i] {
		case '\'':
			if !inDouble {
				if inSingle && i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func hasLeadingTab(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ':
			continue
		case '\t':
			return true
		default:
			return false
		}
	}
	return false
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func parseYAMLScalar(s string) any {
	switch s {
	case "[]":
		return []any{}
	case "{}":
		return map[string]any{}
	case "true":
		return true
	case "false":
		return false
	case "null", "~":
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return iv
	}
	return s
}

func validateHTTPTargetURL(rawURL, fieldName string) error {
	for i := 0; i < len(rawURL); i++ {
		c := rawURL[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("%s contains invalid control or whitespace characters", fieldName)
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%s must be a valid http:// or https:// URL", fieldName)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain embedded credentials; use sync_basic_auth_* or sync_bearer_token_env instead", fieldName)
	}
	return nil
}

var validRBACToolNames = map[string]struct{}{
	"list_workspaces":      {},
	"devcontainer_control": {},
	"list_dir":             {},
	"read_file":            {},
	"apply_patch":          {},
	"read_media":           {},
	"shared_assets":        {},
	"create_preview_link":  {},
	"search_code":          {},
	"git_workflow":         {},
	"run_bash":             {},
	"run_python":           {},
	"forge_workflow":       {},
	"start_bg":             {},
	"bg_task":              {},
	"runtime_ops":          {},
	"review_code":          {},
	"dispatch_subagent":    {},
}

var readOnlyRBACToolNames = map[string]struct{}{
	"list_workspaces":     {},
	"list_dir":            {},
	"read_file":           {},
	"read_media":          {},
	"create_preview_link": {},
	"search_code":         {},
	"git_workflow":        {},
	"forge_workflow":      {},
	"shared_assets":       {},
	"bg_task":             {},
	"runtime_ops":         {},
	"review_code":         {},
}

func clientHasWriteCapability(c BuiltinOAuthClientConfig) bool {
	denied := make(map[string]struct{}, len(c.DeniedTools))
	for _, raw := range c.DeniedTools {
		if t := strings.TrimSpace(raw); t != "" {
			denied[t] = struct{}{}
		}
	}

	var allowed []string
	for _, raw := range c.AllowedTools {
		if t := strings.TrimSpace(raw); t != "" {
			allowed = append(allowed, t)
		}
	}

	role := strings.ToLower(strings.TrimSpace(c.Role))
	if len(allowed) > 0 {
		for _, t := range allowed {
			if _, isDenied := denied[t]; isDenied {
				continue
			}
			if _, isRO := readOnlyRBACToolNames[t]; !isRO {
				return true
			}
		}
		if c.AllowSharedSpaceWrite {
			if _, isDenied := denied["shared_assets"]; !isDenied {
				return true
			}
		}
		if c.AllowSubagentDispatch {
			if _, isDenied := denied["dispatch_subagent"]; !isDenied {
				return true
			}
		}
		return false
	}

	if role == "reviewer" {
		return false
	}

	// developer or omitted role: permits standard workspace/control-plane tools plus opted-in gated tools, minus denied.
	if c.AllowSharedSpaceWrite {
		if _, isDenied := denied["shared_assets"]; !isDenied {
			return true
		}
	}
	for t := range validRBACToolNames {
		if _, isDenied := denied[t]; isDenied {
			continue
		}
		if t == "review_code" && !c.AllowSubagentReview {
			continue
		}
		if t == "dispatch_subagent" && !c.AllowSubagentDispatch {
			continue
		}
		if _, isRO := readOnlyRBACToolNames[t]; !isRO {
			return true
		}
	}
	return false
}

func validateSingleWriteClient(clients map[string]BuiltinOAuthClientConfig) error {
	var writers []string
	for rawID, c := range clients {
		if clientHasWriteCapability(c) {
			writers = append(writers, strings.TrimSpace(rawID))
		}
	}
	if len(writers) > 1 {
		sort.Strings(writers)
		return fmt.Errorf("auth.oauth.builtin.clients permits at most one write-capable client per workspace-mcp instance (found %d: %s); assign role \"reviewer\" or read-only allowed_tools to additional clients", len(writers), strings.Join(writers, ", "))
	}
	return nil
}

func validateClientRBACConfig(c BuiltinOAuthClientConfig, fieldPrefix string) error {
	role := strings.ToLower(strings.TrimSpace(c.Role))
	switch role {
	case "", "reviewer", "developer":
	default:
		return fmt.Errorf("invalid %s.role %q (must be reviewer or developer)", fieldPrefix, c.Role)
	}
	if role == "reviewer" && c.AllowSharedSpaceWrite {
		return fmt.Errorf("%s cannot set allow_shared_space_write=true with role \"reviewer\"", fieldPrefix)
	}
	if role == "reviewer" && c.AllowSubagentDispatch {
		return fmt.Errorf("%s cannot set allow_subagent_dispatch=true with role \"reviewer\"", fieldPrefix)
	}
	if c.MaxBGWaitTimeout.Duration < 0 {
		return fmt.Errorf("%s.max_bg_wait_timeout cannot be negative", fieldPrefix)
	}

	allowedCount := 0
	for _, rawTool := range c.AllowedTools {
		t := strings.TrimSpace(rawTool)
		if t == "" {
			continue
		}
		if _, ok := validRBACToolNames[t]; !ok {
			return fmt.Errorf("unknown %s.allowed_tools entry %q", fieldPrefix, rawTool)
		}
		if t == "review_code" && !c.AllowSubagentReview {
			return fmt.Errorf("%s.allowed_tools entry %q requires allow_subagent_review=true", fieldPrefix, t)
		}
		if t == "dispatch_subagent" && !c.AllowSubagentDispatch {
			return fmt.Errorf("%s.allowed_tools entry %q requires allow_subagent_dispatch=true", fieldPrefix, t)
		}
		allowedCount++
	}
	if role != "" && allowedCount > 0 {
		return fmt.Errorf("%s cannot set both role (%q) and allowed_tools; use role with optional denied_tools, or allowed_tools alone", fieldPrefix, role)
	}

	for _, rawTool := range c.DeniedTools {
		t := strings.TrimSpace(rawTool)
		if t == "" {
			continue
		}
		if _, ok := validRBACToolNames[t]; !ok {
			return fmt.Errorf("unknown %s.denied_tools entry %q", fieldPrefix, rawTool)
		}
	}

	for _, rawProj := range c.AllowedProjects {
		if err := validateAllowedProjectEntry(rawProj); err != nil {
			return fmt.Errorf("invalid %s.allowed_projects entry %q: %w", fieldPrefix, rawProj, err)
		}
	}
	return nil
}

func validateAllowedProjectEntry(entry string) error {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return errors.New("contains null byte")
	}
	slashed := strings.Trim(filepath.ToSlash(trimmed), "/")
	if slashed == "" || slashed == "." {
		return errors.New("cannot allow bare workspace root")
	}
	segs := strings.Split(slashed, "/")
	if len(segs) > 3 {
		return errors.New("cannot exceed 3 segments (<host>/<owner>/<repo>)")
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("contains invalid path segment")
		}
	}
	return nil
}

func validateCredentialsConfig(c CredentialsConfig) error {
	if err := validateSingleLineNoNull(c.Git.UserName, "credentials.git.user_name"); err != nil {
		return err
	}
	if err := validateSingleLineNoNull(c.Git.UserEmail, "credentials.git.user_email"); err != nil {
		return err
	}
	if p := strings.TrimSpace(c.Git.SSHKeyPath); p != "" {
		if err := validateSingleLineNoNull(p, "credentials.git.ssh_key_path"); err != nil {
			return err
		}
		if !filepath.IsAbs(p) {
			return fmt.Errorf("credentials.git.ssh_key_path %q must be an absolute path", c.Git.SSHKeyPath)
		}
	}
	if p := strings.TrimSpace(c.Git.SSHKnownHostsPath); p != "" {
		if err := validateSingleLineNoNull(p, "credentials.git.ssh_known_hosts_path"); err != nil {
			return err
		}
		if !filepath.IsAbs(p) {
			return fmt.Errorf("credentials.git.ssh_known_hosts_path %q must be an absolute path", c.Git.SSHKnownHostsPath)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Git.SSHStrictHostKeyChecking)) {
	case "", "yes", "accept-new", "no":
	default:
		return fmt.Errorf("invalid credentials.git.ssh_strict_host_key_checking %q (must be yes, accept-new, or no)", c.Git.SSHStrictHostKeyChecking)
	}
	if strings.TrimSpace(c.Git.SSHKeyPath) == "" {
		if strings.TrimSpace(c.Git.SSHKnownHostsPath) != "" {
			return errors.New("credentials.git.ssh_key_path is required when credentials.git.ssh_known_hosts_path is set")
		}
		if strings.TrimSpace(c.Git.SSHStrictHostKeyChecking) != "" {
			return errors.New("credentials.git.ssh_key_path is required when credentials.git.ssh_strict_host_key_checking is set")
		}
	}

	for _, rawURL := range c.Git.InsecureURLs {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			return errors.New("credentials.git.insecure_urls entries cannot be empty")
		}
		if err := validateSingleLineNoNull(trimmed, "credentials.git.insecure_urls"); err != nil {
			return err
		}
		hostPart := trimmed
		if strings.Contains(hostPart, "://") {
			u, err := url.Parse(hostPart)
			if err != nil || strings.TrimSpace(u.Host) == "" {
				return fmt.Errorf("invalid credentials.git.insecure_urls entry %q", rawURL)
			}
			if u.Scheme != "http" && u.Scheme != "https" {
				return fmt.Errorf("invalid credentials.git.insecure_urls entry %q: scheme must be http or https", rawURL)
			}
			hostPart = u.Host
		}
		if err := validateAllowedHost(hostPart); err != nil {
			return fmt.Errorf("invalid credentials.git.insecure_urls entry %q: %w", rawURL, err)
		}
	}

	if len(c.Git.Hosts) > 0 {
		seenGitHosts := make(map[string]struct{}, len(c.Git.Hosts))
		for rawHost, hc := range c.Git.Hosts {
			normHost := strings.ToLower(strings.TrimSpace(rawHost))
			if normHost == "" || strings.Contains(normHost, "://") || strings.ContainsAny(normHost, " \t\r\n/\\?#\x00") {
				return fmt.Errorf("invalid credentials.git.hosts key %q: must be a bare host or host:port without scheme, path, or whitespace", rawHost)
			}
			if strings.Contains(normHost, ":") {
				h, portStr, splitErr := net.SplitHostPort(normHost)
				if splitErr != nil || strings.TrimSpace(h) == "" || strings.TrimSpace(portStr) == "" {
					return fmt.Errorf("invalid credentials.git.hosts key %q: invalid host:port", rawHost)
				}
				if portNum, pErr := strconv.Atoi(portStr); pErr != nil || portNum <= 0 || portNum > 65535 {
					return fmt.Errorf("invalid credentials.git.hosts key %q: invalid port %q", rawHost, portStr)
				}
			}
			if _, dup := seenGitHosts[normHost]; dup {
				return fmt.Errorf("duplicate credentials.git.hosts key %q after case-insensitive normalization", rawHost)
			}
			seenGitHosts[normHost] = struct{}{}

			prefix := fmt.Sprintf("credentials.git.hosts[%q]", rawHost)
			if err := validateSingleLineNoNull(hc.UserName, prefix+".user_name"); err != nil {
				return err
			}
			if err := validateSingleLineNoNull(hc.UserEmail, prefix+".user_email"); err != nil {
				return err
			}
			if p := strings.TrimSpace(hc.SSHKeyPath); p != "" {
				if err := validateSingleLineNoNull(p, prefix+".ssh_key_path"); err != nil {
					return err
				}
				if !filepath.IsAbs(p) {
					return fmt.Errorf("%s.ssh_key_path %q must be an absolute path", prefix, hc.SSHKeyPath)
				}
			}
			if p := strings.TrimSpace(hc.SSHKnownHostsPath); p != "" {
				if err := validateSingleLineNoNull(p, prefix+".ssh_known_hosts_path"); err != nil {
					return err
				}
				if !filepath.IsAbs(p) {
					return fmt.Errorf("%s.ssh_known_hosts_path %q must be an absolute path", prefix, hc.SSHKnownHostsPath)
				}
			}
			switch strings.ToLower(strings.TrimSpace(hc.SSHStrictHostKeyChecking)) {
			case "", "yes", "accept-new", "no":
			default:
				return fmt.Errorf("invalid %s.ssh_strict_host_key_checking %q (must be yes, accept-new, or no)", prefix, hc.SSHStrictHostKeyChecking)
			}
			effectiveSSHKey := strings.TrimSpace(hc.SSHKeyPath)
			if effectiveSSHKey == "" {
				effectiveSSHKey = strings.TrimSpace(c.Git.SSHKeyPath)
			}
			if effectiveSSHKey == "" {
				if strings.TrimSpace(hc.SSHKnownHostsPath) != "" {
					return fmt.Errorf("%s.ssh_key_path (or global credentials.git.ssh_key_path) is required when ssh_known_hosts_path is set", prefix)
				}
				if strings.TrimSpace(hc.SSHStrictHostKeyChecking) != "" {
					return fmt.Errorf("%s.ssh_key_path (or global credentials.git.ssh_key_path) is required when ssh_strict_host_key_checking is set", prefix)
				}
			}
		}
	}

	if err := validateEnvVarName(c.GitHub.TokenEnv, "credentials.github.token_env", false); err != nil {
		return err
	}
	if ghHost := strings.TrimSpace(c.GitHub.Host); ghHost != "" {
		if err := validateAllowedHost(ghHost); err != nil {
			return fmt.Errorf("invalid credentials.github.host %q: %w", c.GitHub.Host, err)
		}
		if strings.TrimSpace(c.GitHub.TokenEnv) == "" {
			return errors.New("credentials.github.token_env is required when credentials.github.host is set")
		}
	}

	seenNames := make(map[string]struct{}, len(c.Gitea))
	defaultCount := 0
	for rawName, entry := range c.Gitea {
		name := strings.TrimSpace(rawName)
		if name == "" || strings.ContainsAny(name, " \t\r\n:\"'\x00") {
			return fmt.Errorf("invalid credentials.gitea key %q (must be a non-empty identifier without whitespace, quotes, or colons)", rawName)
		}
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("duplicate credentials.gitea login name %q", name)
		}
		seenNames[name] = struct{}{}

		prefix := fmt.Sprintf("credentials.gitea[%q]", name)
		if strings.TrimSpace(entry.URL) == "" {
			return fmt.Errorf("%s.url is required", prefix)
		}
		if err := validateHTTPTargetURL(strings.TrimSpace(entry.URL), prefix+".url"); err != nil {
			return err
		}
		if err := validateEnvVarName(entry.TokenEnv, prefix+".token_env", true); err != nil {
			return err
		}
		if err := validateSingleLineNoNull(entry.User, prefix+".user"); err != nil {
			return err
		}
		if entry.Default {
			defaultCount++
		}
	}
	if defaultCount > 1 {
		return fmt.Errorf("credentials.gitea permits at most one default login (found %d)", defaultCount)
	}
	return nil
}

func validateSingleLineNoNull(v, field string) error {
	if containsCRLF(v) || strings.ContainsRune(v, 0) {
		return fmt.Errorf("%s cannot contain CR, LF, or null characters", field)
	}
	return nil
}

func validateSubagentConfig(s SubagentConfig, srv ServerConfig) error {
	if s.DefaultTimeout.Duration <= 0 || s.MaxTimeout.Duration <= 0 {
		return errors.New("subagent timeouts must be positive")
	}
	if s.DefaultTimeout.Duration > s.MaxTimeout.Duration {
		return errors.New("subagent.default_timeout cannot exceed subagent.max_timeout")
	}
	if s.IdleTTL.Duration < 0 {
		return errors.New("subagent.idle_ttl cannot be negative")
	}
	if s.ReviewMaxDiffBytes < 0 || s.ReviewMaxDiffBytes > MaxReviewMaxDiffBytes {
		return fmt.Errorf("subagent.review_max_diff_bytes must be between 0 and %d", MaxReviewMaxDiffBytes)
	}
	if err := validateEnvVarName(s.ReviewHTTP.BearerTokenEnv, "subagent.review_http.bearer_token_env", false); err != nil {
		return err
	}
	execPrefer := strings.ToLower(strings.TrimSpace(s.DispatchExecModePrefer))
	if execPrefer != "" && execPrefer != "subagent" && execPrefer != "devcontainer" {
		return fmt.Errorf("invalid subagent.dispatch_exec_mode_prefer %q (must be \"subagent\" or \"devcontainer\")", s.DispatchExecModePrefer)
	}
	for roleName, role := range s.Roles {
		if err := validateSubagentRoleConfig(roleName, role, s.MaxTimeout.Duration); err != nil {
			return err
		}
	}
	for _, envName := range s.APIKeyEnvs {
		if err := validateEnvVarName(envName, "subagent.api_key_envs", true); err != nil {
			return err
		}
	}

	if !s.Enabled {
		if s.ReviewHTTP.Enabled {
			return errors.New("subagent.enabled must be true when subagent.review_http.enabled is true")
		}
		return nil
	}

	backend := strings.ToLower(strings.TrimSpace(s.Backend))
	if backend == "" {
		backend = "pi"
	}
	if backend != "pi" {
		return fmt.Errorf("invalid subagent.backend %q (supported: pi)", s.Backend)
	}

	rt := strings.ToLower(strings.TrimSpace(s.Runtime))
	if rt == "" {
		rt = "docker"
	}
	switch rt {
	case "docker":
		img := strings.TrimSpace(s.DockerImage)
		if img == "" {
			return errors.New("subagent.docker_image is required when subagent.runtime is \"docker\"")
		}
		if strings.HasPrefix(img, "-") || strings.ContainsAny(img, " \t\r\n\x00") {
			return fmt.Errorf("invalid subagent.docker_image %q", s.DockerImage)
		}
		if db := strings.TrimSpace(s.DockerBinary); db != "" {
			if strings.HasPrefix(db, "-") || strings.ContainsAny(db, "\r\n\x00") {
				return fmt.Errorf("invalid subagent.docker_binary %q", s.DockerBinary)
			}
		}
		if s.Container.PidsLimit < 0 {
			return fmt.Errorf("subagent.container.pids_limit cannot be negative (%d)", s.Container.PidsLimit)
		}
		if mem := strings.TrimSpace(s.Container.Memory); mem != "" {
			if strings.HasPrefix(mem, "-") || strings.ContainsAny(mem, " \t\r\n\x00") {
				return fmt.Errorf("invalid subagent.container.memory %q", s.Container.Memory)
			}
		}
		if cpus := strings.TrimSpace(s.Container.CPUs); cpus != "" {
			if strings.HasPrefix(cpus, "-") || strings.ContainsAny(cpus, " \t\r\n\x00") {
				return fmt.Errorf("invalid subagent.container.cpus %q", s.Container.CPUs)
			}
		}
		if cn := strings.TrimSpace(s.Container.NamePrefix); cn != "" {
			if strings.HasPrefix(cn, "-") || strings.ContainsAny(cn, " /\\\t\r\n\x00") {
				return fmt.Errorf("invalid subagent.container.name_prefix %q", s.Container.NamePrefix)
			}
		}
		if bin := strings.TrimSpace(s.Binary); bin != "" {
			if strings.HasPrefix(bin, "-") || strings.ContainsAny(bin, "\r\n\x00") {
				return fmt.Errorf("invalid subagent.binary %q", s.Binary)
			}
		}
	case "direct":
		bin := strings.TrimSpace(s.Binary)
		if bin == "" {
			return errors.New("subagent.binary is required when subagent.runtime is \"direct\"")
		}
		if strings.HasPrefix(bin, "-") || strings.ContainsAny(bin, "\r\n\x00") {
			return fmt.Errorf("invalid subagent.binary %q", s.Binary)
		}
		if !filepath.IsAbs(bin) && strings.ContainsAny(bin, "/\\") {
			return fmt.Errorf("subagent.binary %q must be an absolute path or a bare command name when subagent.runtime is \"direct\"", s.Binary)
		}
	default:
		return fmt.Errorf("invalid subagent.runtime %q (must be docker or direct)", s.Runtime)
	}

	for _, pair := range [][2]string{
		{s.Model, "subagent.model"},
		{s.LLMProvider, "subagent.llm_provider"},
		{s.ReviewModel, "subagent.review_model"},
		{s.ReviewLLMProvider, "subagent.review_llm_provider"},
		{s.SessionDir, "subagent.session_dir"},
	} {
		if err := validateSingleLineNoNull(pair[0], pair[1]); err != nil {
			return err
		}
	}
	if sd := strings.TrimSpace(s.SessionDir); sd != "" && !filepath.IsAbs(sd) {
		return fmt.Errorf("subagent.session_dir %q must be an absolute path", s.SessionDir)
	}
	if strings.ContainsRune(s.ReviewPrompt, '\x00') {
		return errors.New("subagent.review_prompt contains NUL byte")
	}
	if strings.ContainsRune(s.FullReviewPrompt, '\x00') {
		return errors.New("subagent.full_review_prompt contains NUL byte")
	}
	if err := validateSingleLineNoNull(s.ReviewPromptFile, "subagent.review_prompt_file"); err != nil {
		return err
	}
	if err := validateSingleLineNoNull(s.FullReviewPromptFile, "subagent.full_review_prompt_file"); err != nil {
		return err
	}
	if rpf := strings.TrimSpace(s.ReviewPromptFile); rpf != "" {
		if !filepath.IsAbs(rpf) {
			return fmt.Errorf("subagent.review_prompt_file %q must be an absolute path", s.ReviewPromptFile)
		}
		if strings.TrimSpace(s.ReviewPrompt) != "" {
			return errors.New("subagent.review_prompt and subagent.review_prompt_file are mutually exclusive")
		}
	}
	if frpf := strings.TrimSpace(s.FullReviewPromptFile); frpf != "" {
		if !filepath.IsAbs(frpf) {
			return fmt.Errorf("subagent.full_review_prompt_file %q must be an absolute path", s.FullReviewPromptFile)
		}
		if strings.TrimSpace(s.FullReviewPrompt) != "" {
			return errors.New("subagent.full_review_prompt and subagent.full_review_prompt_file are mutually exclusive")
		}
	}

	if !s.ReviewEnabled && !s.DispatchEnabled && !s.ReviewHTTP.Enabled {
		return errors.New("subagent.enabled=true requires at least one of review_enabled, dispatch_enabled, or review_http.enabled")
	}

	if s.ReviewHTTP.Enabled {
		if err := validateEnvVarName(s.ReviewHTTP.BearerTokenEnv, "subagent.review_http.bearer_token_env", true); err != nil {
			return err
		}
		path := strings.TrimSpace(s.ReviewHTTP.Path)
		if path == "" {
			path = "/v1/review"
		}
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \t\r\n?#{}") {
			return fmt.Errorf("invalid subagent.review_http.path %q (must start with / without whitespace or query)", s.ReviewHTTP.Path)
		}
		if err := validateReviewHTTPPathConflict(path, srv); err != nil {
			return err
		}
		if s.ReviewHTTP.MaxConcurrent < 0 {
			return fmt.Errorf("subagent.review_http.max_concurrent cannot be negative (%d)", s.ReviewHTTP.MaxConcurrent)
		}
		if s.ReviewHTTP.RateLimitPerMin < 0 {
			return fmt.Errorf("subagent.review_http.rate_limit_per_min cannot be negative (%d)", s.ReviewHTTP.RateLimitPerMin)
		}
	}
	return nil
}

func validateReviewHTTPPathConflict(rawPath string, srv ServerConfig) error {
	path := strings.TrimSpace(rawPath)
	if path == "/" {
		return fmt.Errorf("subagent.review_http.path %q cannot be the root path /", rawPath)
	}
	norm := strings.TrimRight(path, "/")

	mcpPath := strings.TrimSpace(srv.MCPPath)
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") {
		mcpPath = "/" + mcpPath
	}
	mcpNorm := strings.TrimRight(mcpPath, "/")

	healthPath := strings.TrimSpace(srv.HealthPath)
	if healthPath == "" {
		healthPath = "/healthz"
	}
	healthNorm := strings.TrimRight(healthPath, "/")

	reservedExact := []string{
		mcpNorm,
		healthNorm,
		"/favicon.ico",
		"/icon.svg",
		"/icon.png",
		"/apple-touch-icon.png",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/oauth/authorize",
		"/oauth/token",
	}
	if mcpNorm != "" && mcpNorm != "/" {
		reservedExact = append(reservedExact, "/.well-known/oauth-protected-resource"+mcpNorm)
	}
	for _, r := range reservedExact {
		if norm == r {
			return fmt.Errorf("subagent.review_http.path %q conflicts with reserved server endpoint %q", rawPath, r)
		}
	}

	if norm == "/preview" || strings.HasPrefix(norm, "/preview/") {
		return fmt.Errorf("subagent.review_http.path %q conflicts with reserved /preview/ route prefix", rawPath)
	}

	if srv.TasksUIEnabled {
		tasksPath := strings.TrimSpace(srv.TasksPath)
		if tasksPath == "" {
			tasksPath = "/tasks"
		}
		if !strings.HasPrefix(tasksPath, "/") {
			tasksPath = "/" + tasksPath
		}
		tasksNorm := strings.TrimRight(tasksPath, "/")
		if norm == tasksNorm || (tasksNorm != "" && strings.HasPrefix(norm, tasksNorm+"/")) {
			return fmt.Errorf("subagent.review_http.path %q conflicts with server.tasks_path %q", rawPath, tasksNorm)
		}
	}
	return nil
}

func validateServerEndpointPaths(srv ServerConfig) error {
	mcpPath := strings.TrimSpace(srv.MCPPath)
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") || containsCRLF(mcpPath) || strings.ContainsAny(mcpPath, " \t?#{}") {
		return fmt.Errorf("invalid server.mcp_path %q: must be a clean path starting with '/'", srv.MCPPath)
	}
	mcpNorm := strings.TrimRight(mcpPath, "/")
	if mcpNorm == "" {
		mcpNorm = "/"
	}

	healthPath := strings.TrimSpace(srv.HealthPath)
	if healthPath == "" {
		healthPath = "/healthz"
	}
	if !strings.HasPrefix(healthPath, "/") || healthPath == "/" || containsCRLF(healthPath) || strings.ContainsAny(healthPath, " \t?#{}") {
		return fmt.Errorf("invalid server.health_path %q: must be a clean non-root path starting with '/'", srv.HealthPath)
	}
	healthNorm := strings.TrimRight(healthPath, "/")

	if mcpNorm == healthNorm {
		return fmt.Errorf("server.mcp_path %q and server.health_path %q must not collide", mcpPath, healthPath)
	}

	reservedFixed := []string{
		"/favicon.ico",
		"/icon.svg",
		"/icon.png",
		"/apple-touch-icon.png",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/oauth/authorize",
		"/oauth/token",
	}
	checkReserved := func(fieldName, rawVal, norm string) error {
		for _, r := range reservedFixed {
			if norm == r {
				return fmt.Errorf("%s %q conflicts with reserved server endpoint %q", fieldName, rawVal, r)
			}
		}
		if norm == "/preview" || strings.HasPrefix(norm, "/preview/") {
			return fmt.Errorf("%s %q conflicts with reserved /preview/ route prefix", fieldName, rawVal)
		}
		return nil
	}
	if err := checkReserved("server.mcp_path", srv.MCPPath, mcpNorm); err != nil {
		return err
	}
	if err := checkReserved("server.health_path", srv.HealthPath, healthNorm); err != nil {
		return err
	}

	if srv.TasksUIEnabled {
		tp := strings.TrimSpace(srv.TasksPath)
		if tp == "" {
			tp = "/tasks"
		}
		if !strings.HasPrefix(tp, "/") || tp == "/" || containsCRLF(tp) || strings.ContainsAny(tp, " \t?#{}") {
			return fmt.Errorf("invalid server.tasks_path %q: must be a clean non-root path starting with '/'", srv.TasksPath)
		}
		cleanTP := strings.TrimRight(tp, "/")
		if err := checkReserved("server.tasks_path", srv.TasksPath, cleanTP); err != nil {
			return err
		}
		if cleanTP == mcpNorm || strings.HasPrefix(mcpNorm, cleanTP+"/") {
			return fmt.Errorf("server.tasks_path %q must not collide with mcp_path %q", srv.TasksPath, mcpPath)
		}
		if cleanTP == healthNorm || strings.HasPrefix(healthNorm, cleanTP+"/") {
			return fmt.Errorf("server.tasks_path %q must not collide with health_path %q", srv.TasksPath, healthPath)
		}
	}
	return nil
}

// SecretEnvNames returns all explicitly configured secret environment variable names
// across the config so OutputProcessor.FilterEnv can strip them verbatim regardless of naming.
func (c *Config) SecretEnvNames() []string {
	if c == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(name string) {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			seen[trimmed] = struct{}{}
		}
	}

	add(c.Assets.SyncBasicAuthPassEnv)
	add(c.Assets.SyncBearerTokenEnv)
	add(c.Assets.OutboxSyncBasicAuthPassEnv)
	add(c.Assets.OutboxSyncBearerTokenEnv)

	add(c.Preview.RedisPasswordEnv)
	add(c.Preview.SigningSecretEnv)

	add(c.Auth.OAuth.Builtin.ClientSecretEnv)
	add(c.Auth.OAuth.Builtin.AdminPasswordEnv)
	add(c.Auth.OAuth.Builtin.SigningSecretEnv)
	for _, cl := range c.Auth.OAuth.Builtin.Clients {
		add(cl.ClientSecretEnv)
	}

	add(c.Credentials.GitHub.TokenEnv)
	for _, g := range c.Credentials.Gitea {
		add(g.TokenEnv)
	}

	for _, envName := range c.Subagent.APIKeyEnvs {
		add(envName)
	}
	add(c.Subagent.ReviewHTTP.BearerTokenEnv)

	add(c.Notifications.Email.PasswordEnv)
	add(c.Notifications.Webhook.BearerTokenEnv)
	add(c.Notifications.Webhook.SecretEnv)

	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

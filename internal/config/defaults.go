package config

import (
	"time"
)

// Default returns a secure-by-default baseline configuration with built-in self-hosted
// OAuth 2.0 enabled (zero third-party dependencies, local_dev_bypass=false).
// Workspace.AllowedProjects is initialized to UnrestrictedAllowlist() so Default()+Resolve()
// matches omitted-key semantics.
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
			EditToolMode:      EditToolModeApplyPatch,
			AllowedProjects:   UnrestrictedAllowlist(),
			AllowedCloneHosts: []string{},
			HostAliases:       map[string]string{},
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
			MaxSyncTasks:           16,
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
			WorkflowGuidance: WorkflowGuidanceConfig{
				Enabled:                      false,
				ReviewLessonReminderInterval: 4,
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
		Logging: LoggingConfig{
			Level:            "info",
			TaskLogRetention: Duration{Duration: 168 * time.Hour},
		},
		Notifications: NotificationsConfig{
			//Why: Keep review/subagent and explicit background=true git/clone/devcontainer tasks
			// always-notified by default so min_bg_duration (30s) filters noisy short-lived
			// start_bg shell commands without silently dropping other async workflow alerts.
			AlwaysNotifyKinds: []string{"review", "subagent", "clone", "git", "devcontainer"},
			MinBGDuration:     Duration{Duration: 30 * time.Second},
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
		Sideload: SideloadConfig{
			Assets: AssetsConfig{
				MaxImportBytes:    50 * 1024 * 1024,
				SyncTimeout:       Duration{Duration: 30 * time.Second},
				MaxExportBytes:    50 * 1024 * 1024,
				OutboxSyncTimeout: Duration{Duration: 30 * time.Second},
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
			Blender: BlenderConfig{
				Timeout:             Duration{Duration: 10 * time.Minute},
				QueueWaitTimeout:    Duration{Duration: 30 * time.Minute},
				MaxQueueDepth:       4,
				MaxInputBytes:       500 * 1024 * 1024,
				MaxOutputBytes:      100 * 1024 * 1024,
				MaxArtifacts:        16,
				MaxTotalOutputBytes: 200 * 1024 * 1024,
			},
			ComfyUI: ComfyUIConfig{
				Timeout:               Duration{Duration: 10 * time.Minute},
				PollInterval:          Duration{Duration: 2 * time.Second},
				MaxConcurrent:         2,
				MaxArtifactBytes:      50 * 1024 * 1024,
				MaxArtifacts:          16,
				MaxTotalArtifactBytes: 200 * 1024 * 1024,
			},
		},
	}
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

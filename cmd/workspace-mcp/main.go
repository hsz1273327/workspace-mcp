package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/mcp"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/mcpbridge"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

var version = "dev"

func main() {
	mcpbridge.DefaultClientVersion = version
	if security.MaybeRunLandlockHelper() {
		return
	}

	var configPath string
	var showVersion bool
	flag.StringVar(&configPath, "config", os.Getenv("WORKSPACE_MCP_CONFIG"), "path to YAML or JSON config file")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("workspace-mcp %s\n", version)
		return
	}

	if err := runServer(configPath); err != nil {
		os.Exit(1)
	}
}

func runServer(configPath string) error {
	plan, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		return err
	}
	cfg := plan.Config()

	logger := newLogger(cfg.Logging.Level)
	slog.SetDefault(logger)

	sigCtx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()

	guard, err := security.NewPathGuard(cfg.Workspace.Root, cfg.Workspace.AllowedProjects)
	if err != nil {
		logger.Error("failed to initialize path guard", "error", err)
		return err
	}

	verifier, builtinOAuth, err := buildAuthMiddleware(cfg, logger)
	if err != nil {
		logger.Error("failed to initialize authentication verifier", "error", err)
		return err
	}
	internalAuth, err := buildInternalAuthMiddleware(cfg, logger)
	if err != nil {
		logger.Error("failed to initialize internal listener authentication verifier", "error", err)
		return err
	}

	router, outputProc, sandboxMode, err := initRuntimeAndSandbox(cfg, logger)
	if err != nil {
		return err
	}

	wsSvc := workspace.NewService(guard)
	taskMgr := newTaskManager(cfg, guard, router, outputProc, sandboxMode)

	// Centralized 4-phase shutdown orchestrator enforcing strict resource ownership:
	// Phase 1 (stop accepting) -> Phase 2 (CancelActiveRuns + HTTP drain) ->
	// Phase 3 (concurrent bounded drain) -> Phase 4 (reverse-order shared resource teardown).
	shutdownOrch := NewShutdownOrchestrator(logger)
	shutdownOrch.RegisterStopAccepting(taskMgr.BeginShutdown)
	shutdownOrch.RegisterCancelActive(taskMgr.CancelActiveRuns)
	shutdownOrch.SetTaskDrainer(taskMgr.Drain)
	shutdownLogged := false
	defer func() {
		res := shutdownOrch.Shutdown()
		if shutdownLogged {
			return
		}
		if res.HTTPShutdownErr != nil || !res.AllProcessesDrained || len(res.RetainedResources) > 0 || len(res.FailedResources) > 0 {
			logger.Warn("workspace-mcp teardown completed with incomplete drain",
				"http_err", res.HTTPShutdownErr,
				"http_drained", res.HTTPDrained,
				"tasks_drained", res.TasksDrained,
				"subagent_runs_drained", res.SubagentRunsDrained,
				"retained_resources", res.RetainedResources,
				"failed_resources", res.FailedResources,
			)
		}
	}()

	if err := wireCredentialsAndNotifiers(cfg, logger, taskMgr, outputProc, shutdownOrch); err != nil {
		return err
	}

	subagentEng, subErr := subagent.NewEngine(cfg.Sideload.Subagent, guard.Root(), outputProc)
	if subErr != nil {
		logger.Error("failed to initialize subagent engine", "error", subErr)
		return subErr
	}
	if subagentEng != nil {
		shutdownOrch.RegisterStopAccepting(subagentEng.BeginShutdown)
		shutdownOrch.RegisterCancelActive(subagentEng.CancelActiveRuns)
		shutdownOrch.SetSubagentDrainer(subagentEng.DrainDetailed)
		logger.Info("subagent engine enabled", "summary", subagentEng.Summary())
	}

	previewSvc, err := buildPreviewService(sigCtx, cfg, logger)
	if err != nil {
		logger.Error("failed to initialize preview service", "error", err)
		return err
	}
	if previewSvc != nil {
		shutdownOrch.RegisterResource(SharedResource{
			Name:           "preview-redis-store",
			RequireDrained: true,
			Close:          func() { _ = previewSvc.Close() },
		})
	}

	authorizer, err := security.NewAuthorizerFromPlan(plan)
	if err != nil {
		logger.Error("failed to initialize client RBAC authorizer", "error", err)
		return err
	}

	httpRT, err := mcp.NewHTTPRuntime(mcp.Dependencies{
		Version:      version,
		Plan:         plan,
		Config:       cfg,
		Logger:       logger,
		Auth:         verifier,
		InternalAuth: internalAuth,
		OAuthServer:  builtinOAuth,
		Authorizer:   authorizer,
		Workspace:    wsSvc,
		Tasks:        taskMgr,
		Preview:      previewSvc,
		Subagent:     subagentEng,
	})
	if err != nil {
		logger.Error("failed to build MCP HTTP runtime", "error", err)
		return err
	}
	shutdownOrch.RegisterStopAccepting(httpRT.StopAccepting)
	shutdownOrch.RegisterCancelActive(httpRT.CancelActive)
	shutdownOrch.RegisterResource(SharedResource{
		Name:           "mcp_sideload_runtime",
		RequireDrained: true,
		CloseErr:       httpRT.Close,
	})

	return serveAndDrain(sigCtx, cfg, logger, guard, httpRT.Handler, httpRT.InternalHandler, taskMgr, router, subagentEng, shutdownOrch, &shutdownLogged)
}

func initRuntimeAndSandbox(cfg *config.Config, logger *slog.Logger) (*runtime.Router, *security.OutputProcessor, security.SandboxMode, error) {
	overrides := make(map[string]runtime.Mode, len(cfg.Runtime.ProjectOverrides))
	for proj, ov := range cfg.Runtime.ProjectOverrides {
		overrides[proj] = runtime.Mode(ov.Mode)
	}
	router := runtime.NewRouter(runtime.Mode(cfg.Runtime.DefaultMode), overrides, cfg.Runtime.DevContainerCLI)
	outputProc := security.NewOutputProcessor(
		cfg.Logging.TaskLogDir,
		cfg.Execution.MaxInlineOutputBytes,
		cfg.Execution.RedactEnvKeys,
	)
	secretEnvNames := cfg.SecretEnvNames()
	outputProc.AddExactRedactEnvNames(secretEnvNames...)
	resolvedSecretValues := make([]string, 0, len(secretEnvNames))
	for _, name := range secretEnvNames {
		if value := os.Getenv(name); value != "" {
			resolvedSecretValues = append(resolvedSecretValues, value)
		}
	}
	outputProc.AddRedactValues(resolvedSecretValues...)
	router.SetEnvFilter(outputProc.FilterEnv)

	sandboxMode, err := security.NormalizeSandboxMode(cfg.Execution.Sandbox.Mode)
	if err != nil {
		logger.Error("failed to initialize sandbox mode", "error", err)
		return nil, nil, "", err
	}
	if sandboxMode != security.SandboxOff {
		abi := security.LandlockABIVersion()
		if abi >= 1 && !cfg.Execution.Sandbox.BlockTCP {
			slog.Warn("Linux Landlock sandbox is active but outbound TCP is permitted by default because execution.sandbox.block_tcp=false",
				"landlock_abi", abi,
				"block_tcp", false,
			)
		}
		if abi >= 1 && abi < 4 && cfg.Execution.Sandbox.BlockTCP && sandboxMode == security.SandboxAuto {
			slog.Warn("Linux Landlock kernel ABI does not support TCP connect restriction; downgrading to filesystem-only confinement because execution.sandbox.mode=auto",
				"landlock_abi", abi,
				"required_abi", 4,
				"block_tcp", true,
			)
		}
	}
	return router, outputProc, sandboxMode, nil
}

func newTaskManager(cfg *config.Config, guard *security.PathGuard, router *runtime.Router, outputProc *security.OutputProcessor, sandboxMode security.SandboxMode) *task.Manager {
	return task.NewManager(guard, router, outputProc, task.Limits{
		DefaultSyncTimeout:     cfg.Execution.DefaultSyncTimeout.Duration,
		MaxSyncTimeout:         cfg.Execution.MaxSyncTimeout.Duration,
		MaxSyncTasks:           cfg.Execution.MaxSyncTasks,
		MaxBGTasks:             cfg.Execution.MaxBGTasks,
		MaxRetainedBGTasks:     cfg.Execution.MaxRetainedBGTasks,
		BGTaskRetention:        cfg.Execution.BGTaskRetention.Duration,
		DefaultBGTimeout:       cfg.Execution.DefaultBGTimeout.Duration,
		MaxBGTimeout:           cfg.Execution.MaxBGTimeout.Duration,
		DefaultBGWaitTimeout:   cfg.Execution.DefaultBGWaitTimeout.Duration,
		MaxBGWaitTimeout:       cfg.Execution.MaxBGWaitTimeout.Duration,
		BGWaitProgressInterval: cfg.Execution.BGWaitProgressInterval.Duration,
		TaskLogRetention:       cfg.Logging.TaskLogRetention.Duration,
		ControlCLI: task.ControlCLIPolicy{
			PolicyMode:                task.ControlCLIPolicyMode(cfg.Execution.ControlCLI.PolicyMode),
			AllowedCLIs:               cfg.Execution.ControlCLI.AllowedCLIs,
			AllowedGitGlobalFlags:     cfg.Execution.ControlCLI.AllowedGitGlobalFlags,
			AllowedGitSubcommands:     cfg.Execution.ControlCLI.AllowedGitSubcommands,
			AllowedGHSubcommands:      cfg.Execution.ControlCLI.AllowedGHSubcommands,
			AllowedTeaSubcommands:     cfg.Execution.ControlCLI.AllowedTeaSubcommands,
			ExtraDeniedGitFlags:       cfg.Execution.ControlCLI.ExtraDeniedGitFlags,
			ExtraDeniedGitSubcommands: cfg.Execution.ControlCLI.ExtraDeniedGitSubcommands,
			GitCommitPolicy:           buildTaskGitCommitPolicy(cfg.Execution.ControlCLI.GitCommitPolicy),
			ForgeWorkflow: task.ForgeWorkflowPolicy{
				PRGateEnabled:           cfg.Execution.ControlCLI.ForgeWorkflow.PRGateEnabled,
				RequireVerifiedEvidence: cfg.Execution.ControlCLI.ForgeWorkflow.RequireVerifiedEvidence,
				ExemptPrefixes:          cfg.Execution.ControlCLI.ForgeWorkflow.ExemptPrefixes,
				TemplateDir:             cfg.Execution.ControlCLI.ForgeWorkflow.TemplateDir,
			},
		},
		WorkflowGuidanceEnabled:          cfg.Execution.WorkflowGuidance.Enabled,
		WorkflowGuidanceConfirmationMode: workflow.NormalizeConfirmationMode(cfg.Execution.WorkflowGuidance.ConfirmationMode),
		ReviewLessonReminderInterval:     cfg.Execution.WorkflowGuidance.ReviewLessonReminderInterval,
		Sandbox: security.SandboxConfig{
			Mode:            sandboxMode,
			ExtraROPaths:    cfg.Execution.Sandbox.ExtraROPaths,
			ExtraRWPaths:    cfg.Execution.Sandbox.ExtraRWPaths,
			BlockTCPConnect: cfg.Execution.Sandbox.BlockTCP,
		},
		Notifications: task.NotificationPolicy{
			AlwaysNotifyKinds: cfg.Notifications.AlwaysNotifyKinds,
			MinBGDuration:     cfg.Notifications.MinBGDuration.Duration,
		},
	})
}

func wireCredentialsAndNotifiers(cfg *config.Config, logger *slog.Logger, taskMgr *task.Manager, outputProc *security.OutputProcessor, shutdownOrch *ShutdownOrchestrator) error {
	controlCreds, credErr := task.NewControlCredentials(cfg.Credentials)
	if credErr != nil {
		logger.Error("failed to initialize control-plane CLI credentials", "error", credErr)
		return credErr
	}
	//Why: Keep explicit allowed_clone_hosts separate from host_aliases so configuring
	// host_aliases alone does not silently disable default loopback clone allowance.
	taskMgr.SetAllowedCloneHosts(cfg.Workspace.AllowedCloneHosts...)
	if controlCreds != nil {
		//Why: main.go owns ControlCredentials; register it with RequireDrained=true so
		// Phase 4 removes ephemeral askpass/gh/tea files only AFTER both taskMgr and
		// subagentEng finish draining active processes.
		shutdownOrch.RegisterResource(SharedResource{
			Name:           "control_credentials",
			RequireDrained: true,
			Close:          controlCreds.Close,
		})
		taskMgr.SetCredentials(controlCreds)
		outputProc.AddRedactValues(controlCreds.SecretValues()...)
		logger.Info("control-plane CLI startup credentials enabled", "summary", controlCreds.Summary())
	}

	var notifiers []notify.Notifier
	if cfg.Notifications.Email.Enabled {
		emailNotifier, notifyErr := notify.NewEmailNotifier(cfg.Notifications.Email)
		if notifyErr != nil {
			logger.Error("failed to initialize email notifier", "error", notifyErr)
			return notifyErr
		}
		notifiers = append(notifiers, emailNotifier)
		logger.Info("email task completion notifications enabled",
			"smtp_host", cfg.Notifications.Email.SMTPHost,
			"smtp_port", cfg.Notifications.Email.SMTPPort,
			"subject_prefix", cfg.Notifications.Email.SubjectPrefix,
		)
	}
	if cfg.Notifications.Webhook.Enabled {
		webhookNotifier, webhookErr := notify.NewWebhookNotifier(cfg.Notifications.Webhook)
		if webhookErr != nil {
			logger.Error("failed to initialize webhook notifier", "error", webhookErr)
			return webhookErr
		}
		notifiers = append(notifiers, webhookNotifier)
		logger.Info("webhook task completion notifications enabled",
			"target", webhookNotifier.RedactedTarget(),
			"has_bearer", strings.TrimSpace(cfg.Notifications.Webhook.BearerTokenEnv) != "",
			"has_hmac_secret", strings.TrimSpace(cfg.Notifications.Webhook.SecretEnv) != "",
		)
	}
	if combined := notify.NewMultiNotifier(notifiers...); combined != nil {
		taskMgr.SetNotifier(combined)
	}
	return nil
}

func serveAndDrain(ctx context.Context, cfg *config.Config, logger *slog.Logger, guard *security.PathGuard, handler, internalHandler http.Handler, taskMgr *task.Manager, router *runtime.Router, subagentEng *subagent.Engine, shutdownOrch *ShutdownOrchestrator, shutdownLogged *bool) error {

	housekeepingCtx, cancelHousekeeping := context.WithCancel(ctx)
	housekeepingDone := make(chan struct{})
	go func() {
		defer close(housekeepingDone)
		runHousekeeping(housekeepingCtx, logger, taskMgr, router, subagentEng, cfg.Runtime.DevContainerIdleTTL.Duration)
	}()
	//Why: Cancel housekeeping non-blockingly in Phase 1 so a ReclaimIdle mutex wait never
	// delays Phase 2 cancellation/HTTP drain; await exit right before Phase 3.
	shutdownOrch.RegisterStopAccepting(cancelHousekeeping)
	shutdownOrch.RegisterPreDrain(func() {
		waitDoneWithTimeout(logger, "housekeeping loop", housekeepingDone, 5*time.Second)
	})

	primaryAddr, internalAddr, errCh, err := startDualListeners(cfg, handler, internalHandler, shutdownOrch)
	if err != nil {
		logger.Error("failed to start HTTP listener(s)", "error", err)
		return err
	}
	logger.Info("starting workspace-mcp server",
		"version", version,
		"listen_addr", primaryAddr,
		"internal_listen_addr", internalAddr,
		"internal_auth_mode", cfg.Server.InternalListener.AuthMode,
		"mcp_path", cfg.Server.MCPPath,
		"health_path", cfg.Server.HealthPath,
		"local_dev_bypass", cfg.Auth.LocalDevBypass,
		"auth_mode", cfg.Auth.Mode,
		"oauth_provider", cfg.Auth.OAuth.Provider,
		"allowed_hosts", cfg.Server.AllowedHosts,
		"workspace_root", guard.Root(),
	)
	if internalAddr != "" {
		logger.Info("isolated internal listener active",
			"internal_listen_addr", internalAddr,
			"internal_auth_mode", cfg.Server.InternalListener.AuthMode,
			"internal_allowed_hosts", cfg.Server.InternalListener.AllowedHosts,
			"internal_allowed_origins", cfg.Server.InternalListener.AllowedOrigins,
		)
	}

	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Error("server exited with error", "error", serveErr)
			return serveErr
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining HTTP server and background tasks")
		if shutdownLogged != nil {
			*shutdownLogged = true
		}
		res := shutdownOrch.Shutdown()
		if res.HTTPShutdownErr == nil && res.AllProcessesDrained && len(res.RetainedResources) == 0 && len(res.FailedResources) == 0 {
			logger.Info("workspace-mcp stopped cleanly")
			return nil
		}
		logger.Warn("workspace-mcp stopped with incomplete drain",
			"http_err", res.HTTPShutdownErr,
			"http_drained", res.HTTPDrained,
			"tasks_drained", res.TasksDrained,
			"subagent_runs_drained", res.SubagentRunsDrained,
			"retained_resources", res.RetainedResources,
			"failed_resources", res.FailedResources,
		)
		return fmt.Errorf("shutdown completed with incomplete drain (http_err=%v, all_processes_drained=%t, retained=%v, failed=%v)",
			res.HTTPShutdownErr, res.AllProcessesDrained, res.RetainedResources, res.FailedResources)
	}
	return nil
}

func housekeepingInterval(idleTTL time.Duration) time.Duration {
	if idleTTL <= 0 {
		return 15 * time.Minute
	}
	interval := idleTTL / 2
	if interval > 5*time.Minute {
		interval = 5 * time.Minute
	}
	if interval < time.Second {
		interval = time.Second
	}
	return interval
}

func runHousekeeping(ctx context.Context, logger *slog.Logger, taskMgr *task.Manager, router *runtime.Router, subagentEng *subagent.Engine, idleTTL time.Duration) {
	interval := housekeepingInterval(idleTTL)
	logger.Debug("starting housekeeping loop",
		"interval", interval.String(),
		"devcontainer_idle_ttl", idleTTL.String(),
	)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if removed := taskMgr.CleanExpiredLogs(now); removed > 0 {
				logger.Info("cleaned expired task logs", "removed", removed)
			}
			if pruned := taskMgr.CleanExpiredBGTasks(now); pruned > 0 {
				logger.Info("cleaned expired completed background tasks", "removed", pruned)
			}
			if idleTTL > 0 {
				activeRoots := taskMgr.ActiveRepoRoots()
				if reclaimed := router.ReclaimIdleDevContainers(ctx, idleTTL, activeRoots); len(reclaimed) > 0 {
					logger.Info("reclaimed idle devcontainers", "count", len(reclaimed))
				}
			}
			if subagentEng != nil && subagentEng.ReclaimIdle(ctx, now) {
				logger.Info("reclaimed idle subagent container")
			}
		}
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func buildAuthMiddleware(cfg *config.Config, logger *slog.Logger) (security.HTTPMiddleware, *security.BuiltinOAuthServer, error) {
	if cfg.Auth.LocalDevBypass {
		logger.Warn("auth.local_dev_bypass=true is active; authentication is disabled on loopback")
		v, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
		return v, nil, err
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.Auth.Mode))
	if mode == "" {
		mode = "oauth"
	}

	var cfVerifier *security.CFJWTVerifier
	var oauthVerifier security.BearerVerifier
	var builtinOAuth *security.BuiltinOAuthServer
	var err error

	if mode == "cloudflare_access" || mode == "both" {
		cfVerifier, err = security.NewCFJWTVerifier(security.AuthOptions{
			LocalDevBypass:              false,
			TeamDomain:                  strings.TrimSpace(cfg.Auth.CloudflareAccess.TeamDomain),
			Audience:                    strings.TrimSpace(cfg.Auth.CloudflareAccess.Audience),
			ClockSkew:                   cfg.Auth.CloudflareAccess.ClockSkew.Duration,
			JWKSRefreshInterval:         cfg.Auth.CloudflareAccess.JWKSRefreshInterval.Duration,
			AllowServiceTokenCSRFBypass: cfg.Auth.CloudflareAccess.AllowServiceTokenCSRFBypass,
			AllowedServiceTokenIDs:      cfg.Auth.CloudflareAccess.AllowedServiceTokenIDs,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("cloudflare access verifier: %w", err)
		}
	}

	if mode == "oauth" || mode == "both" {
		provider := strings.ToLower(strings.TrimSpace(cfg.Auth.OAuth.Provider))
		if provider == "" {
			provider = "builtin"
		}
		switch provider {
		case "builtin":
			builtinOAuth, err = buildBuiltinOAuthServer(cfg, logger)
			if err != nil {
				return nil, nil, err
			}
			oauthVerifier = builtinOAuth
		case "external":
			oauthVerifier, err = security.NewOAuthVerifier(security.OAuthOptions{
				LocalDevBypass:      false,
				PublicURL:           cfg.Auth.OAuth.PublicURL,
				Issuer:              cfg.Auth.OAuth.Issuer,
				JWKSURL:             cfg.Auth.OAuth.JWKSURL,
				UserInfoURL:         cfg.Auth.OAuth.UserInfoURL,
				TokenInfoURL:        cfg.Auth.OAuth.TokenInfoURL,
				OpaqueTokenMode:     cfg.Auth.OAuth.OpaqueTokenMode,
				OpaqueCacheTTL:      cfg.Auth.OAuth.OpaqueCacheTTL.Duration,
				Audience:            cfg.Auth.OAuth.Audience,
				AllowedSubjects:     cfg.Auth.OAuth.AllowedSubjects,
				AllowedEmails:       cfg.Auth.OAuth.AllowedEmails,
				ClockSkew:           cfg.Auth.OAuth.ClockSkew.Duration,
				JWKSRefreshInterval: cfg.Auth.OAuth.JWKSRefreshInterval.Duration,
				TrustedProxies:      cfg.Server.TrustedProxies,
				ClientIPHeader:      cfg.Server.ClientIPHeader,
			})
			if err != nil {
				return nil, nil, fmt.Errorf("external oauth verifier: %w", err)
			}
		default:
			return nil, nil, fmt.Errorf("unsupported auth.oauth.provider %q", cfg.Auth.OAuth.Provider)
		}
	}

	switch mode {
	case "cloudflare_access":
		return cfVerifier, nil, nil
	case "oauth":
		return oauthVerifier, builtinOAuth, nil
	case "both":
		multi, err := security.NewMultiAuthVerifier(cfVerifier, oauthVerifier)
		return multi, builtinOAuth, err
	default:
		return nil, nil, fmt.Errorf("unsupported auth.mode %q", cfg.Auth.Mode)
	}
}

func buildBuiltinOAuthServer(cfg *config.Config, logger *slog.Logger) (*security.BuiltinOAuthServer, error) {
	bCfg := cfg.Auth.OAuth.Builtin
	adminPass := os.Getenv(strings.TrimSpace(bCfg.AdminPasswordEnv))
	if adminPass == "" {
		return nil, fmt.Errorf("built-in OAuth admin password env var %q is empty", bCfg.AdminPasswordEnv)
	}
	var signingSecret []byte
	if envName := strings.TrimSpace(bCfg.SigningSecretEnv); envName != "" {
		raw := strings.TrimSpace(os.Getenv(envName))
		if raw == "" {
			//Why: Match buildPreviewService/client_secret_env fail-closed semantics so an unset
			// configured signing_secret_env never silently downgrades to an ephemeral key.
			return nil, fmt.Errorf("built-in OAuth signing_secret_env %q is configured but empty or unset (set it or clear signing_secret_env for ephemeral mode)", envName)
		}
		signingSecret = []byte(raw)
	}

	builtinOpts := security.BuiltinOAuthOptions{
		PublicURL:                  cfg.Auth.OAuth.PublicURL,
		MCPPath:                    cfg.Server.MCPPath,
		AdminPassword:              adminPass,
		SigningSecret:              signingSecret,
		AllowedRedirectURIs:        bCfg.AllowedRedirectURIs,
		AllowedRedirectURIPrefixes: bCfg.AllowedRedirectURIPrefixes,
		ScopesSupported:            cfg.Auth.OAuth.ScopesSupported,
		AccessTokenTTL:             bCfg.AccessTokenTTL.Duration,
		RefreshTokenTTL:            bCfg.RefreshTokenTTL.Duration,
		StateFile:                  bCfg.StateFile,
		TrustedProxies:             cfg.Server.TrustedProxies,
		ClientIPHeader:             cfg.Server.ClientIPHeader,
	}
	if len(bCfg.Clients) > 0 {
		clientIDs := make([]string, 0, len(bCfg.Clients))
		for id := range bCfg.Clients {
			clientIDs = append(clientIDs, id)
		}
		sort.Strings(clientIDs)
		clients := make([]security.BuiltinOAuthClient, 0, len(clientIDs))
		for _, id := range clientIDs {
			cCfg := bCfg.Clients[id]
			var secret string
			if envName := strings.TrimSpace(cCfg.ClientSecretEnv); envName != "" {
				secret = os.Getenv(envName)
				if secret == "" {
					return nil, fmt.Errorf("built-in OAuth client %q secret env var %q is empty (set it or clear client_secret_env for public PKCE clients)", id, envName)
				}
			}
			clients = append(clients, security.BuiltinOAuthClient{
				ClientID:                   id,
				ClientSecret:               secret,
				AllowedRedirectURIs:        cCfg.AllowedRedirectURIs,
				AllowedRedirectURIPrefixes: cCfg.AllowedRedirectURIPrefixes,
			})
		}
		builtinOpts.Clients = clients
	} else {
		var clientSecret string
		if envName := strings.TrimSpace(bCfg.ClientSecretEnv); envName != "" {
			clientSecret = os.Getenv(envName)
			if clientSecret == "" {
				return nil, fmt.Errorf("built-in OAuth client secret env var %q is empty (set it or clear client_secret_env for public PKCE clients)", envName)
			}
		}
		builtinOpts.ClientID = bCfg.ClientID
		builtinOpts.ClientSecret = clientSecret
	}

	builtinOAuth, err := security.NewBuiltinOAuthServer(builtinOpts)
	if err != nil {
		return nil, fmt.Errorf("built-in oauth server: %w", err)
	}
	if builtinOAuth.EphemeralSigningSecret() {
		logger.Warn("built-in OAuth signing_secret_env is empty; generated an ephemeral signing secret (issued tokens will invalidate on restart)",
			"signing_secret_env", bCfg.SigningSecretEnv,
		)
	}
	if weak, reason := security.CheckWeakPassword(adminPass); weak {
		logger.Warn("built-in OAuth / /tasks admin password appears weak; use a high-entropy password of at least 12 characters",
			"admin_password_env", bCfg.AdminPasswordEnv,
			"reason", reason,
		)
	}
	return builtinOAuth, nil
}

func buildPreviewService(ctx context.Context, cfg *config.Config, logger *slog.Logger) (*preview.Service, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	redisURL := strings.TrimSpace(cfg.Preview.RedisURL)
	if redisURL == "" {
		return nil, nil
	}

	var redisPass string
	if envName := strings.TrimSpace(cfg.Preview.RedisPasswordEnv); envName != "" {
		redisPass = os.Getenv(envName)
		if redisPass == "" {
			return nil, fmt.Errorf("preview redis password env var %q is empty", envName)
		}
	}
	var signingSecret []byte
	if envName := strings.TrimSpace(cfg.Preview.SigningSecretEnv); envName != "" {
		raw := strings.TrimSpace(os.Getenv(envName))
		if raw == "" {
			return nil, fmt.Errorf("preview.signing_secret_env %q is configured but empty or unset", envName)
		}
		signingSecret = []byte(raw)
	}

	var maxBulkReply int64
	if cfg.Preview.MaxFileBytes > 0 {
		//Why: Bound RESP bulk replies closely to preview.max_file_bytes (+128 KiB framing headroom)
		// instead of allowing a 256 MiB allocation when preview.max_file_bytes is much smaller.
		maxBulkReply = cfg.Preview.MaxFileBytes + 128*1024
	}
	store, err := preview.NewRedisStore(preview.RedisOptions{
		URL:               redisURL,
		Password:          redisPass,
		KeyPrefix:         cfg.Preview.KeyPrefix,
		DialTimeout:       cfg.Preview.DialTimeout.Duration,
		IOTimeout:         cfg.Preview.IOTimeout.Duration,
		MaxBulkReplyBytes: maxBulkReply,
	})
	if err != nil {
		return nil, fmt.Errorf("configure preview redis store: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, cfg.Preview.DialTimeout.Duration)
	defer cancel()
	if err := store.Ping(pingCtx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("connect to preview redis/valkey sidecar: %w", err)
	}

	//Why: Match Stage A validatePreviewConfig fallback order (preview.public_url ->
	// auth.oauth.public_url -> auth.public_origin) so auth.public_origin-only deployments
	// do not pass config validation and then fail preview.NewService at startup.
	publicBase := strings.TrimSpace(cfg.Preview.PublicURL)
	if publicBase == "" {
		publicBase = strings.TrimSpace(cfg.Auth.OAuth.PublicURL)
	}
	if publicBase == "" {
		publicBase = strings.TrimSpace(cfg.Auth.PublicOrigin)
	}

	svc, err := preview.NewService(preview.Options{
		Store:         store,
		PublicBaseURL: publicBase,
		SigningSecret: signingSecret,
		DefaultTTL:    cfg.Preview.DefaultTTL.Duration,
		MaxTTL:        cfg.Preview.MaxTTL.Duration,
		MaxFileBytes:  cfg.Preview.MaxFileBytes,
	})
	if err != nil {
		_ = store.Close()
		return nil, err
	}

	logger.Info("ephemeral preview links enabled",
		"key_prefix", cfg.Preview.KeyPrefix,
		"default_ttl", cfg.Preview.DefaultTTL.String(),
		"max_ttl", cfg.Preview.MaxTTL.String(),
		"max_file_bytes", cfg.Preview.MaxFileBytes,
	)
	return svc, nil
}

func buildTaskGitCommitPolicy(cfg config.GitCommitPolicyConfig) task.GitCommitPolicy {
	out := task.GitCommitPolicy{
		Enabled:                    cfg.Enabled,
		RequireBilingualParity:     cfg.RequireBilingualParity,
		CheckBilingualLinks:        cfg.CheckBilingualLinks,
		EnforceDocBranchOnly:       cfg.EnforceDocBranchOnly,
		EnforceDesignBranchOnly:    cfg.EnforceDesignBranchOnly,
		BlockReleaseWithDesignDocs: cfg.BlockReleaseWithDesignDocs,
		DesignDocMaxBytes:          cfg.DesignDocMaxBytes,
		AllowedBranchPrefixes:      cfg.AllowedBranchPrefixes,
		PublicSurfaceGlobs:         cfg.PublicSurfaceGlobs,
		DocGlobs:                   cfg.DocGlobs,
		DocsReviewedTrailer:        cfg.DocsReviewedTrailer,
	}
	if len(cfg.Projects) > 0 {
		out.Projects = make(map[string]task.GitCommitProjectPolicy, len(cfg.Projects))
		for k, v := range cfg.Projects {
			out.Projects[k] = task.GitCommitProjectPolicy{
				Enabled:                    v.Enabled,
				RequireBilingualParity:     v.RequireBilingualParity,
				CheckBilingualLinks:        v.CheckBilingualLinks,
				EnforceDocBranchOnly:       v.EnforceDocBranchOnly,
				EnforceDesignBranchOnly:    v.EnforceDesignBranchOnly,
				BlockReleaseWithDesignDocs: v.BlockReleaseWithDesignDocs,
				DesignDocMaxBytes:          v.DesignDocMaxBytes,
				AllowedBranchPrefixes:      v.AllowedBranchPrefixes,
				PublicSurfaceGlobs:         v.PublicSurfaceGlobs,
				DocGlobs:                   v.DocGlobs,
				DocsReviewedTrailer:        v.DocsReviewedTrailer,
			}
		}
	}
	return out
}

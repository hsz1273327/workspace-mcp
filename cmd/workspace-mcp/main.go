package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/mcp"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

var version = "dev"

func main() {
	var configPath string
	var showVersion bool
	flag.StringVar(&configPath, "config", os.Getenv("WORKSPACE_MCP_CONFIG"), "path to YAML or JSON config file")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("workspace-mcp %s\n", version)
		return
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	logger := newLogger(cfg.Logging.Level)
	slog.SetDefault(logger)

	guard, err := security.NewPathGuard(cfg.Workspace.Root, cfg.Workspace.AllowedProjects)
	if err != nil {
		logger.Error("failed to initialize path guard", "error", err)
		os.Exit(1)
	}

	verifier, err := buildAuthMiddleware(cfg)
	if err != nil {
		logger.Error("failed to initialize authentication verifier", "error", err)
		os.Exit(1)
	}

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

	wsSvc := workspace.NewService(guard)
	taskMgr := task.NewManager(guard, router, outputProc, task.Limits{
		DefaultSyncTimeout: cfg.Execution.DefaultSyncTimeout.Duration,
		MaxSyncTimeout:     cfg.Execution.MaxSyncTimeout.Duration,
		MaxBGTasks:         cfg.Execution.MaxBGTasks,
		MaxRetainedBGTasks: cfg.Execution.MaxRetainedBGTasks,
		DefaultBGTimeout:   cfg.Execution.DefaultBGTimeout.Duration,
		MaxBGTimeout:       cfg.Execution.MaxBGTimeout.Duration,
		TaskLogRetention:   cfg.Logging.TaskLogRetention.Duration,
		ControlCLI: task.ControlCLIPolicy{
			PolicyMode:                task.ControlCLIPolicyMode(cfg.Execution.ControlCLI.PolicyMode),
			AllowedCLIs:               cfg.Execution.ControlCLI.AllowedCLIs,
			AllowedGitGlobalFlags:     cfg.Execution.ControlCLI.AllowedGitGlobalFlags,
			ExtraDeniedGitFlags:       cfg.Execution.ControlCLI.ExtraDeniedGitFlags,
			ExtraDeniedGitSubcommands: cfg.Execution.ControlCLI.ExtraDeniedGitSubcommands,
		},
	})

	if cfg.Notifications.Email.Enabled {
		emailNotifier, notifyErr := notify.NewEmailNotifier(cfg.Notifications.Email)
		if notifyErr != nil {
			logger.Error("failed to initialize email notifier", "error", notifyErr)
			os.Exit(1)
		}
		taskMgr.SetNotifier(emailNotifier)
		logger.Info("email task completion notifications enabled",
			"smtp_host", cfg.Notifications.Email.SMTPHost,
			"smtp_port", cfg.Notifications.Email.SMTPPort,
			"subject_prefix", cfg.Notifications.Email.SubjectPrefix,
		)
	}

	handler, err := mcp.NewHTTPHandler(mcp.Dependencies{
		Version:   version,
		Config:    cfg,
		Auth:      verifier,
		Workspace: wsSvc,
		Tasks:     taskMgr,
	})
	if err != nil {
		logger.Error("failed to build MCP HTTP handler", "error", err)
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Addr:         cfg.Server.ListenAddr,
		Handler:      handler,
		ReadTimeout:  cfg.Server.ReadTimeout.Duration,
		WriteTimeout: cfg.Server.WriteTimeout.Duration,
		IdleTimeout:  cfg.Server.IdleTimeout.Duration,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go runHousekeeping(ctx, logger, taskMgr, router, cfg.Runtime.DevContainerIdleTTL.Duration)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting workspace-mcp server",
			"version", version,
			"listen_addr", cfg.Server.ListenAddr,
			"mcp_path", cfg.Server.MCPPath,
			"health_path", cfg.Server.HealthPath,
			"local_dev_bypass", cfg.Auth.LocalDevBypass,
			"auth_mode", cfg.Auth.Mode,
			"allowed_hosts", cfg.Server.AllowedHosts,
			"workspace_root", guard.Root(),
		)
		if serveErr := httpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Error("server exited with error", "error", serveErr)
			taskMgr.Shutdown()
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining HTTP server and background tasks")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("http server shutdown error", "error", err)
		}
		taskMgr.Shutdown()
		logger.Info("workspace-mcp stopped cleanly")
	}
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

func runHousekeeping(ctx context.Context, logger *slog.Logger, taskMgr *task.Manager, router *runtime.Router, idleTTL time.Duration) {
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
			if idleTTL > 0 {
				activeRoots := taskMgr.ActiveRepoRoots()
				if reclaimed := router.ReclaimIdleDevContainers(ctx, idleTTL, activeRoots); len(reclaimed) > 0 {
					logger.Info("reclaimed idle devcontainers", "count", len(reclaimed))
				}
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

func buildAuthMiddleware(cfg *config.Config) (security.HTTPMiddleware, error) {
	if cfg.Auth.LocalDevBypass {
		return security.NewCFJWTVerifier(security.AuthOptions{
			LocalDevBypass: true,
		})
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Auth.Mode))
	if mode == "" {
		mode = "cloudflare_access"
	}

	var cfVerifier *security.CFJWTVerifier
	var oauthVerifier *security.OAuthVerifier
	var err error

	if mode == "cloudflare_access" || mode == "both" {
		cfVerifier, err = security.NewCFJWTVerifier(security.AuthOptions{
			LocalDevBypass:      false,
			TeamDomain:          cfg.Auth.CloudflareAccess.TeamDomain,
			Audience:            cfg.Auth.CloudflareAccess.Audience,
			ClockSkew:           cfg.Auth.CloudflareAccess.ClockSkew.Duration,
			JWKSRefreshInterval: cfg.Auth.CloudflareAccess.JWKSRefreshInterval.Duration,
		})
		if err != nil {
			return nil, fmt.Errorf("cloudflare access verifier: %w", err)
		}
	}
	if mode == "oauth" || mode == "both" {
		oauthVerifier, err = security.NewOAuthVerifier(security.OAuthOptions{
			LocalDevBypass:      false,
			PublicURL:           cfg.Auth.OAuth.PublicURL,
			Issuer:              cfg.Auth.OAuth.Issuer,
			JWKSURL:             cfg.Auth.OAuth.JWKSURL,
			Audience:            cfg.Auth.OAuth.Audience,
			AllowedSubjects:     cfg.Auth.OAuth.AllowedSubjects,
			AllowedEmails:       cfg.Auth.OAuth.AllowedEmails,
			ClockSkew:           cfg.Auth.OAuth.ClockSkew.Duration,
			JWKSRefreshInterval: cfg.Auth.OAuth.JWKSRefreshInterval.Duration,
		})
		if err != nil {
			return nil, fmt.Errorf("oauth verifier: %w", err)
		}
	}

	switch mode {
	case "cloudflare_access":
		return cfVerifier, nil
	case "oauth":
		return oauthVerifier, nil
	case "both":
		return security.NewMultiAuthVerifier(cfVerifier, oauthVerifier)
	default:
		return nil, fmt.Errorf("unsupported auth.mode %q", cfg.Auth.Mode)
	}
}

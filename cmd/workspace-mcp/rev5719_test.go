package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestBuildBuiltinOAuthServer_FailsClosedOnEmptySigningSecretEnv(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "WORKSPACE_MCP_TEST_ADMIN_PW_5719"
	cfg.Auth.OAuth.Builtin.SigningSecretEnv = "WORKSPACE_MCP_TEST_EMPTY_OAUTH_SECRET_5719"
	cfg.Auth.OAuth.Builtin.ClientSecretEnv = ""
	t.Setenv("WORKSPACE_MCP_TEST_ADMIN_PW_5719", "very-strong-test-password-123")
	t.Setenv("WORKSPACE_MCP_TEST_EMPTY_OAUTH_SECRET_5719", "")

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := buildBuiltinOAuthServer(cfg, logger)
	if err == nil {
		t.Fatal("expected error when signing_secret_env is configured but empty")
	}
	if !strings.Contains(err.Error(), "signing_secret_env") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestShutdownOrchestrator_Phase3BoundsHTTPWait(t *testing.T) {
	o := NewShutdownOrchestrator(slog.New(slog.NewTextHandler(io.Discard, nil)))
	o.HTTPDrainTimeout = 50 * time.Millisecond
	o.TaskDrainTimeout = 50 * time.Millisecond
	o.SubagentDrainTimeout = 50 * time.Millisecond
	sealed := make(chan struct{})
	o.SetHTTPShutdownWithSeal(func(ctx context.Context) error {
		close(sealed)
		time.Sleep(500 * time.Millisecond)
		return nil
	}, sealed)

	start := time.Now()
	res := o.ShutdownContext(context.Background())
	elapsed := time.Since(start)

	if res.HTTPDrained {
		t.Fatal("expected HTTPDrained=false when HTTP shutdown hook ignores context")
	}
	if res.HTTPShutdownErr == nil {
		t.Fatal("expected HTTPShutdownErr to be set on timeout")
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("shutdown blocked too long waiting for unresponsive HTTP hook: %v", elapsed)
	}
}

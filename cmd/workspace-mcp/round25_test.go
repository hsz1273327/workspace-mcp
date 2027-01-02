package main

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestBuildPreviewService_FailsClosedOnEmptySigningSecretEnv(t *testing.T) {
	cfg := config.Default()
	cfg.Preview.RedisURL = "redis://127.0.0.1:6379/0"
	cfg.Preview.SigningSecretEnv = "WORKSPACE_MCP_TEST_EMPTY_PREVIEW_SECRET"
	// Even if built-in OAuth signing secret env is set, preview must not silently reuse it.
	cfg.Auth.OAuth.Builtin.SigningSecretEnv = "WORKSPACE_MCP_TEST_OAUTH_SECRET"
	t.Setenv("WORKSPACE_MCP_TEST_EMPTY_PREVIEW_SECRET", "")
	t.Setenv("WORKSPACE_MCP_TEST_OAUTH_SECRET", "oauth-secret-must-not-be-reused-for-preview")

	svc, err := buildPreviewService(context.Background(), cfg, slog.Default())
	if err == nil || !strings.Contains(err.Error(), "preview.signing_secret_env") {
		t.Fatalf("expected fail-closed error for empty preview.signing_secret_env, got svc=%v err=%v", svc, err)
	}
}

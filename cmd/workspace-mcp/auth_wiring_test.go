package main

import (
	"io"
	"log/slog"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestBuildAuthMiddlewareCFServiceTokenWiring(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. Fail-closed when allow_service_token_csrf_bypass=true with empty allowlist.
	cfgBad := config.Default()
	cfgBad.Auth.LocalDevBypass = false
	cfgBad.Auth.Mode = "cloudflare_access"
	cfgBad.Auth.PublicOrigin = "https://mcp.example.com"
	cfgBad.Auth.CloudflareAccess.TeamDomain = "https://team.cloudflareaccess.com"
	cfgBad.Auth.CloudflareAccess.Audience = "test-aud"
	cfgBad.Auth.CloudflareAccess.AllowServiceTokenCSRFBypass = true
	cfgBad.Auth.CloudflareAccess.AllowedServiceTokenIDs = nil

	if _, _, err := buildAuthMiddleware(cfgBad, logger); err == nil {
		t.Fatalf("expected buildAuthMiddleware to fail closed with empty allowed_service_token_ids")
	}

	// 2. Succeeds when allowlist is non-empty.
	cfgGood := config.Default()
	cfgGood.Auth.LocalDevBypass = false
	cfgGood.Auth.Mode = "cloudflare_access"
	cfgGood.Auth.PublicOrigin = "https://mcp.example.com"
	cfgGood.Auth.CloudflareAccess.TeamDomain = "https://team.cloudflareaccess.com"
	cfgGood.Auth.CloudflareAccess.Audience = "test-aud"
	cfgGood.Auth.CloudflareAccess.AllowServiceTokenCSRFBypass = true
	cfgGood.Auth.CloudflareAccess.AllowedServiceTokenIDs = []string{"svc-token-1.access"}

	mw, oauthSrv, err := buildAuthMiddleware(cfgGood, logger)
	if err != nil {
		t.Fatalf("buildAuthMiddleware(good CF): %v", err)
	}
	if oauthSrv != nil {
		t.Fatalf("expected nil builtin OAuthServer in pure cloudflare_access mode")
	}
	if _, ok := mw.(*security.CFJWTVerifier); !ok {
		t.Fatalf("expected *security.CFJWTVerifier, got %T", mw)
	}
}

package mcp

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func newDualListenerTestRuntime(t *testing.T, internalCfg config.InternalListenerConfig, internalAuth security.HTTPMiddleware) *ServerRuntime {
	t.Helper()
	wsRoot := t.TempDir()
	cfg := config.Default()
	cfg.Workspace.Root = wsRoot
	cfg.Server.ListenAddr = "127.0.0.1:8080"
	cfg.Server.AllowedHosts = []string{"mcp.example.com", "127.0.0.1:8080"}
	cfg.Server.InternalListener = internalCfg
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}

	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("config.Resolve: %v", err)
	}
	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           cfg.Auth.OAuth.PublicURL,
		MCPPath:             cfg.Server.MCPPath,
		AdminPassword:       "strong-test-password-1234",
		ClientID:            cfg.Auth.OAuth.Builtin.ClientID,
		AllowedRedirectURIs: cfg.Auth.OAuth.Builtin.AllowedRedirectURIs,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	authz, err := security.NewAuthorizerFromPlan(plan)
	if err != nil {
		t.Fatalf("NewAuthorizerFromPlan: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	outputProc := security.NewOutputProcessor("", 4096, nil)
	taskMgr := task.NewManager(guard, router, outputProc, task.Limits{})

	rt, err := NewHTTPRuntime(Dependencies{
		Version:      "test",
		Plan:         plan,
		Config:       plan.Config(),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         oauthSrv,
		InternalAuth: internalAuth,
		OAuthServer:  oauthSrv,
		Authorizer:   authz,
		Workspace:    workspace.NewService(guard),
		Tasks:        taskMgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	return rt
}

func mcpInitRequest(targetURL, host string) *http.Request {
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`
	req := httptest.NewRequest(http.MethodPost, targetURL, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	return req
}

func TestInternalListenerBearerAndPublicIsolation(t *testing.T) {
	const internalToken = "internal-secret-token-0123456789abcdef012345"
	internalAuth, err := security.NewStaticBearerVerifier(internalToken, "")
	if err != nil {
		t.Fatalf("NewStaticBearerVerifier: %v", err)
	}
	rt := newDualListenerTestRuntime(t, config.InternalListenerConfig{
		ListenAddr:     "127.0.0.1:8081",
		AuthMode:       "bearer",
		BearerTokenEnv: "INTERNAL_TEST_TOKEN",
	}, internalAuth)
	if rt.InternalHandler == nil {
		t.Fatalf("expected non-nil InternalHandler")
	}

	// Public listener always enforces OAuth even from loopback RemoteAddr/Host.
	pubReq := mcpInitRequest("http://127.0.0.1:8080/mcp", "127.0.0.1:8080")
	pubReq.RemoteAddr = "127.0.0.1:54321"
	pubRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusUnauthorized {
		t.Fatalf("public listener without OAuth token: got %d, want 401", pubRec.Code)
	}

	// Internal listener rejects missing or wrong static bearer token.
	intNoAuth := mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081")
	recNoAuth := httptest.NewRecorder()
	rt.InternalHandler.ServeHTTP(recNoAuth, intNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("internal listener without token: got %d, want 401", recNoAuth.Code)
	}

	// Internal listener accepts valid static bearer token.
	intValid := mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081")
	intValid.Header.Set("Authorization", "Bearer "+internalToken)
	recValid := httptest.NewRecorder()
	rt.InternalHandler.ServeHTTP(recValid, intValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("internal listener with valid bearer token: got %d, want 200 (body=%s)", recValid.Code, recValid.Body.String())
	}

	// Internal listener never exposes OAuth metadata/endpoints.
	oauthMetaReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081/.well-known/oauth-protected-resource", nil)
	oauthMetaReq.Host = "127.0.0.1:8081"
	oauthMetaReq.RemoteAddr = "127.0.0.1:54321"
	oauthMetaRec := httptest.NewRecorder()
	rt.InternalHandler.ServeHTTP(oauthMetaRec, oauthMetaReq)
	if oauthMetaRec.Code != http.StatusNotFound {
		t.Fatalf("internal listener should not expose OAuth metadata: got %d, want 404", oauthMetaRec.Code)
	}
}

func TestInternalListenerBypassProxyHeadersAndCSRF(t *testing.T) {
	rt := newDualListenerTestRuntime(t, config.InternalListenerConfig{
		ListenAddr: "127.0.0.1:8081",
		AuthMode:   "bypass",
	}, security.NewInternalBypassVerifier(""))

	// 1. Direct CLI request without Origin/Sec-Fetch-Site succeeds on bypass listener.
	cliReq := mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081")
	cliRec := httptest.NewRecorder()
	rt.InternalHandler.ServeHTTP(cliRec, cliReq)
	if cliRec.Code != http.StatusOK {
		t.Fatalf("internal bypass CLI request: got %d, want 200 (body=%s)", cliRec.Code, cliRec.Body.String())
	}

	// 2. Proxied forwarding headers are always rejected fail-closed with 403.
	for _, hdr := range []string{"CF-Connecting-IP", "X-Forwarded-For", "X-Forwarded-Host", "Forwarded"} {
		req := mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081")
		req.Header.Set(hdr, "198.51.100.7")
		rec := httptest.NewRecorder()
		rt.InternalHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("internal bypass with %s: got %d, want 403", hdr, rec.Code)
		}
	}

	// 3. Cross-origin browser request is rejected by Fail-Closed CSRF guard.
	evilOriginReq := mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081")
	evilOriginReq.Header.Set("Origin", "https://evil.example")
	evilOriginReq.Header.Set("Sec-Fetch-Site", "cross-site")
	evilOriginRec := httptest.NewRecorder()
	rt.InternalHandler.ServeHTTP(evilOriginRec, evilOriginReq)
	if evilOriginRec.Code != http.StatusForbidden {
		t.Fatalf("internal bypass cross-origin browser request: got %d, want 403", evilOriginRec.Code)
	}

	// 4. Same-origin local browser request passes CSRF guard.
	sameOriginReq := mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081")
	sameOriginReq.Header.Set("Origin", "http://127.0.0.1:8081")
	sameOriginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sameOriginRec := httptest.NewRecorder()
	rt.InternalHandler.ServeHTTP(sameOriginRec, sameOriginReq)
	if sameOriginRec.Code != http.StatusOK {
		t.Fatalf("internal bypass same-origin browser request: got %d, want 200 (body=%s)", sameOriginRec.Code, sameOriginRec.Body.String())
	}

	// 5. DNS-rebinding Host header is rejected with 403.
	rebindReq := mcpInitRequest("http://evil.example:8081/mcp", "evil.example:8081")
	rebindRec := httptest.NewRecorder()
	rt.InternalHandler.ServeHTTP(rebindRec, rebindReq)
	if rebindRec.Code != http.StatusForbidden {
		t.Fatalf("internal bypass DNS-rebinding Host: got %d, want 403", rebindRec.Code)
	}

	// 6. Primary public listener still rejects unauthenticated requests.
	pubReq := mcpInitRequest("http://mcp.example.com/mcp", "mcp.example.com")
	pubRec := httptest.NewRecorder()
	rt.Handler.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusUnauthorized {
		t.Fatalf("primary listener should remain 100%% OAuth-enforced: got %d, want 401", pubRec.Code)
	}
}

func TestInternalListenerRemoteAddrPrivateIPAndCanonicalIPv6(t *testing.T) {
	const lanToken = "lan-secret-token-0123456789abcdef0123456789"
	bearerAuth, err := security.NewStaticBearerVerifier(lanToken, "")
	if err != nil {
		t.Fatalf("NewStaticBearerVerifier: %v", err)
	}
	// 1. Wildcard bind with bearer still rejects non-private TCP RemoteAddr even with spoofed Host.
	wildcardRT := newDualListenerTestRuntime(t, config.InternalListenerConfig{
		ListenAddr:        "0.0.0.0:8081",
		AuthMode:          "bearer",
		BearerTokenEnv:    "INTERNAL_TEST_TOKEN",
		AllowWildcardBind: true,
		AllowedHosts:      []string{"127.0.0.1:8081", "192.168.1.10:8081"},
		AllowedOrigins:    []string{"http://192.168.1.50:3000"},
	}, bearerAuth)

	pubPeerReq := mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081")
	pubPeerReq.RemoteAddr = "198.51.100.9:54321"
	pubPeerReq.Header.Set("Authorization", "Bearer "+lanToken)
	pubPeerRec := httptest.NewRecorder()
	wildcardRT.InternalHandler.ServeHTTP(pubPeerRec, pubPeerReq)
	if pubPeerRec.Code != http.StatusForbidden {
		t.Fatalf("public RemoteAddr on wildcard bearer listener: got %d, want 403", pubPeerRec.Code)
	}

	// 2. RFC1918 LAN peer with valid bearer token and explicit private-IP http:// Origin succeeds.
	lanReq := mcpInitRequest("http://192.168.1.10:8081/mcp", "192.168.1.10:8081")
	lanReq.RemoteAddr = "192.168.1.50:54321"
	lanReq.Header.Set("Authorization", "Bearer "+lanToken)
	lanReq.Header.Set("Origin", "http://192.168.1.50:3000")
	lanRec := httptest.NewRecorder()
	wildcardRT.InternalHandler.ServeHTTP(lanRec, lanReq)
	if lanRec.Code != http.StatusOK {
		t.Fatalf("LAN peer with allowed private-IP http Origin: got %d, want 200 (body=%s)", lanRec.Code, lanRec.Body.String())
	}

	// 3. Non-canonical IPv6 bind normalizes to canonical Host and Origin.
	ipv6RT := newDualListenerTestRuntime(t, config.InternalListenerConfig{
		ListenAddr:     "[FD00:0:0:0::1]:8081",
		AuthMode:       "bearer",
		BearerTokenEnv: "INTERNAL_TEST_TOKEN",
	}, bearerAuth)

	ipv6Req := mcpInitRequest("http://[fd00::1]:8081/mcp", "[fd00::1]:8081")
	ipv6Req.RemoteAddr = "[fd00::2]:54321"
	ipv6Req.Header.Set("Authorization", "Bearer "+lanToken)
	ipv6Req.Header.Set("Origin", "http://[fd00::1]:8081")
	ipv6Req.Header.Set("Sec-Fetch-Site", "same-origin")
	ipv6Rec := httptest.NewRecorder()
	ipv6RT.InternalHandler.ServeHTTP(ipv6Rec, ipv6Req)
	if ipv6Rec.Code != http.StatusOK {
		t.Fatalf("canonical IPv6 Host/Origin on non-canonical bind: got %d, want 200 (body=%s)", ipv6Rec.Code, ipv6Rec.Body.String())
	}

	// 3b. Non-default loopback alias (127.0.0.2:8081) pins exact Host and Origin instead of collapsing to 127.0.0.1.
	aliasRT := newDualListenerTestRuntime(t, config.InternalListenerConfig{
		ListenAddr: "127.0.0.2:8081",
		AuthMode:   "bypass",
	}, security.NewInternalBypassVerifier(""))

	aliasReq := mcpInitRequest("http://127.0.0.2:8081/mcp", "127.0.0.2:8081")
	aliasReq.RemoteAddr = "127.0.0.2:54321"
	aliasReq.Header.Set("Origin", "http://127.0.0.2:8081")
	aliasReq.Header.Set("Sec-Fetch-Site", "same-origin")
	aliasRec := httptest.NewRecorder()
	aliasRT.InternalHandler.ServeHTTP(aliasRec, aliasReq)
	if aliasRec.Code != http.StatusOK {
		t.Fatalf("loopback alias 127.0.0.2 Host/Origin: got %d, want 200 (body=%s)", aliasRec.Code, aliasRec.Body.String())
	}

	// 4. Configured client_id is propagated onto request context for RBAC/audit.
	authWithClient := security.NewInternalBypassVerifier("lan-ide")
	var gotClientID string
	handler := authWithClient.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotClientID = security.OAuthClientIDFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, mcpInitRequest("http://127.0.0.1:8081/mcp", "127.0.0.1:8081"))
	if rec.Code != http.StatusNoContent || gotClientID != "lan-ide" {
		t.Fatalf("client_id propagation: status=%d client_id=%q, want 204 and lan-ide", rec.Code, gotClientID)
	}
}

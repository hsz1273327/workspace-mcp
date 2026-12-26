package mcp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func setupMCPTestCFJWKS(t *testing.T) (*rsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	kid := "mcp-cf-kid"
	nB64 := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	jwksBody, _ := json.Marshal(map[string]any{
		"keys": []map[string]string{
			{"kty": "RSA", "kid": kid, "n": nB64, "e": eB64, "alg": "RS256", "use": "sig"},
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	t.Cleanup(srv.Close)
	return priv, kid, srv.URL
}

func signMCPTestCFJWT(t *testing.T, priv *rsa.PrivateKey, kid, teamURL, aud, commonName string) string {
	t.Helper()
	claims := map[string]any{
		"iss": teamURL,
		"aud": []string{aud},
		"exp": time.Now().Add(10 * time.Minute).Unix(),
		"iat": time.Now().Add(-1 * time.Minute).Unix(),
		"sub": "cf-user",
	}
	if commonName != "" {
		claims["common_name"] = commonName
	}
	headerJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payloadJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestPureCFModeNonDefaultTasksPathAndServiceTokenCSRF(t *testing.T) {
	priv, kid, teamURL := setupMCPTestCFJWKS(t)
	aud := "cf-pure-aud"
	svcCN := "ci-runner.access"

	root := t.TempDir()
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "cloudflare_access"
	cfg.Auth.PublicOrigin = "https://mcp.cf-only.example.com"
	cfg.Auth.CloudflareAccess.TeamDomain = "https://team.cloudflareaccess.com"
	cfg.Auth.CloudflareAccess.Audience = aud
	cfg.Auth.CloudflareAccess.AllowServiceTokenCSRFBypass = true
	cfg.Auth.CloudflareAccess.AllowedServiceTokenIDs = []string{svcCN}
	cfg.Server.AllowedHosts = []string{"mcp.cf-only.example.com"}
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/ops/tasks"
	cfg.Workspace.Root = root

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 5,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(taskMgr.Shutdown)

	cfVerifier, err := security.NewCFJWTVerifier(security.AuthOptions{
		TeamDomain:                  teamURL,
		Audience:                    aud,
		AllowServiceTokenCSRFBypass: true,
		AllowedServiceTokenIDs:      []string{svcCN},
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}

	rt, err := NewHTTPRuntime(wireTestPlan(t, Dependencies{
		Version:   "v0.6.0-test",
		Config:    cfg,
		Auth:      cfVerifier,
		Workspace: workspace.NewService(guard),
		Tasks:     taskMgr,
	}))
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	handler := rt.Handler

	cfTok := signMCPTestCFJWT(t, priv, kid, teamURL, aud, svcCN)

	// 1. Unauthenticated GET /ops/tasks -> 401
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "https://mcp.cf-only.example.com/ops/tasks", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /ops/tasks expected 401, got %d", recUnauth.Code)
	}

	// 2. Authenticated GET /ops/tasks with CF cookie -> 200
	reqPage := httptest.NewRequest(http.MethodGet, "https://mcp.cf-only.example.com/ops/tasks", nil)
	reqPage.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: cfTok})
	recPage := httptest.NewRecorder()
	handler.ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK {
		t.Fatalf("CF cookie GET /ops/tasks expected 200, got %d", recPage.Code)
	}

	// 3. POST /ops/tasks/api/bg-missing/kill with CF cookie and NO CSRF headers -> 403
	reqKillNoCSRF := httptest.NewRequest(http.MethodPost, "https://mcp.cf-only.example.com/ops/tasks/api/bg-missing/kill", nil)
	reqKillNoCSRF.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: cfTok})
	recKillNoCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recKillNoCSRF, reqKillNoCSRF)
	if recKillNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("CF cookie POST kill without CSRF headers expected 403, got %d", recKillNoCSRF.Code)
	}

	// 4. POST /ops/tasks/api/bg-missing/kill with CF cookie + matching Origin -> reaches handler (404)
	reqKillOK := httptest.NewRequest(http.MethodPost, "https://mcp.cf-only.example.com/ops/tasks/api/bg-missing/kill", nil)
	reqKillOK.Header.Set("Origin", "https://mcp.cf-only.example.com")
	reqKillOK.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: cfTok})
	recKillOK := httptest.NewRecorder()
	handler.ServeHTTP(recKillOK, reqKillOK)
	if recKillOK.Code != http.StatusNotFound {
		t.Fatalf("CF cookie POST kill with matching Origin expected 404, got %d: %s", recKillOK.Code, recKillOK.Body.String())
	}

	// 5. POST /mcp with allowlisted CF service token header (no cookie) and NO CSRF headers -> passes CSRF (not 401/403).
	reqSvc := httptest.NewRequest(http.MethodPost, "https://mcp.cf-only.example.com/mcp", strings.NewReader(`{}`))
	reqSvc.Header.Set("Cf-Access-Jwt-Assertion", cfTok)
	reqSvc.Header.Set("Content-Type", "application/json")
	recSvc := httptest.NewRecorder()
	handler.ServeHTTP(recSvc, reqSvc)
	if recSvc.Code == http.StatusUnauthorized || recSvc.Code == http.StatusForbidden {
		t.Fatalf("allowlisted CF service token POST /mcp should bypass CSRF, got %d: %s", recSvc.Code, recSvc.Body.String())
	}

	// 6. POST /mcp with allowlisted CF service token header + CF_Authorization cookie and NO CSRF headers -> 403!
	reqSvcCookie := httptest.NewRequest(http.MethodPost, "https://mcp.cf-only.example.com/mcp", strings.NewReader(`{}`))
	reqSvcCookie.Header.Set("Cf-Access-Jwt-Assertion", cfTok)
	reqSvcCookie.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: cfTok})
	reqSvcCookie.Header.Set("Content-Type", "application/json")
	recSvcCookie := httptest.NewRecorder()
	handler.ServeHTTP(recSvcCookie, reqSvcCookie)
	if recSvcCookie.Code != http.StatusForbidden {
		t.Fatalf("CF cookie alongside service token header must enforce CSRF (403), got %d", recSvcCookie.Code)
	}
}

func TestLocalDevBypassLoopbackCSRFBehavior(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.ListenAddr = "127.0.0.1:8080"
	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. CLI/curl POST /mcp without Origin/Sec-Fetch-Site -> allowed past CSRF (not 403).
	reqNoHdr := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(`{}`))
	reqNoHdr.Header.Set("Content-Type", "application/json")
	recNoHdr := httptest.NewRecorder()
	handler.ServeHTTP(recNoHdr, reqNoHdr)
	if recNoHdr.Code == http.StatusForbidden {
		t.Fatalf("local_dev_bypass without browser headers must bypass CSRF, got 403")
	}

	// 2. Cross-origin browser POST /mcp -> rejected 403 even in local_dev_bypass.
	reqCross := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(`{}`))
	reqCross.Header.Set("Origin", "https://evil.example.com")
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	reqCross.Header.Set("Content-Type", "application/json")
	recCross := httptest.NewRecorder()
	handler.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("local_dev_bypass with cross-origin browser headers must reject 403, got %d", recCross.Code)
	}

	// 3. Same-origin loopback browser POST /mcp -> allowed past CSRF.
	reqSame := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(`{}`))
	reqSame.Header.Set("Origin", "http://127.0.0.1:8080")
	reqSame.Header.Set("Sec-Fetch-Site", "same-origin")
	reqSame.Header.Set("Content-Type", "application/json")
	recSame := httptest.NewRecorder()
	handler.ServeHTTP(recSame, reqSame)
	if recSame.Code == http.StatusForbidden {
		t.Fatalf("local_dev_bypass with matching loopback origin must pass CSRF, got 403")
	}
}

func TestRouteTableCoverageAndExemptions(t *testing.T) {
	t.Setenv("TEST_RT_ADMIN_PASS", "super-secret-admin-pass-1234")
	t.Setenv("TEST_RT_SIGN_SECRET", "0123456789abcdef0123456789abcdef")

	root := t.TempDir()
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "TEST_RT_ADMIN_PASS"
	cfg.Auth.OAuth.Builtin.SigningSecretEnv = "TEST_RT_SIGN_SECRET"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://client.example.com/cb/"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": {}}
	cfg.Server.AllowedHosts = []string{"mcp.example.com"}
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"
	cfg.Workspace.Root = root

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 5,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(taskMgr.Shutdown)

	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:                  cfg.Auth.OAuth.PublicURL,
		AdminPassword:              "super-secret-admin-pass-1234",
		SigningSecret:              []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIPrefixes: cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes,
		Clients:                    []security.BuiltinOAuthClient{{ClientID: "c1"}},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	previewSvc, err := preview.NewService(preview.Options{
		Store:         newMemPreviewStore(),
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("mcp-preview-test-secret-key-32bytes"),
		DefaultTTL:    10 * time.Minute,
		MaxTTL:        time.Hour,
		MaxFileBytes:  1024 * 1024,
	})
	if err != nil {
		t.Fatalf("preview.NewService: %v", err)
	}

	rt, err := NewHTTPRuntime(wireTestPlan(t, Dependencies{
		Version:     "v0.6.0-test",
		Config:      cfg,
		Auth:        oauthSrv,
		OAuthServer: oauthSrv,
		Workspace:   workspace.NewService(guard),
		Tasks:       taskMgr,
		Preview:     previewSvc,
	}))
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}

	// Verify all protected routes were recorded by centralized registerRoute.
	wantProtected := []string{
		"/mcp",
		"/oauth/authorize",
		"/tasks",
		"/tasks/",
		"/tasks/login",
		"/tasks/logout",
		"/tasks/api",
		"/tasks/api/",
	}
	gotProtected := rt.ProtectedRoutes
	for _, p := range wantProtected {
		if !slices.Contains(gotProtected, p) {
			t.Errorf("ProtectedRoutes missing %q; got %v", p, gotProtected)
		}
	}

	handler := rt.Handler

	// CSRF-enforced unauthenticated POST endpoints must reject 403 without Origin/Sec-Fetch-Site.
	for _, path := range []string{"/tasks/login", "/oauth/authorize"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com"+path, strings.NewReader("a=b"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s without CSRF headers expected 403, got %d", path, rec.Code)
		}
	}

	// CSRF-exempt POST /oauth/token without Origin/Sec-Fetch-Site must NOT be rejected by CSRF (reaches token handler -> 400).
	recTok := httptest.NewRecorder()
	reqTok := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/oauth/token", strings.NewReader("grant_type=authorization_code"))
	reqTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(recTok, reqTok)
	if recTok.Code == http.StatusForbidden {
		t.Errorf("POST /oauth/token must be exempt from CSRF, got 403")
	}

	// Public GET routes (/healthz, /favicon.ico, /icon.svg, /preview/...) must be accessible without auth.
	for _, path := range []string{"/healthz", "/favicon.ico", "/icon.svg"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://mcp.example.com"+path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s expected 200, got %d", path, rec.Code)
		}
	}
	recPrev := httptest.NewRecorder()
	handler.ServeHTTP(recPrev, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/preview/nonexistent", nil))
	if recPrev.Code == http.StatusUnauthorized || recPrev.Code == http.StatusForbidden {
		t.Errorf("GET /preview/nonexistent should not require session auth, got %d", recPrev.Code)
	}
}

func TestResolveExpectedCSRFOriginsFailFast(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.PublicOrigin = ""
	cfg.Auth.OAuth.PublicURL = ""
	if _, err := resolveExpectedCSRFOrigins(cfg); err == nil {
		t.Fatalf("expected resolveExpectedCSRFOrigins to fail-fast when non-bypass has no public origin")
	}
}

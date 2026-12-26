package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type bearerAuthTransport struct {
	base  http.RoundTripper
	host  string
	token string
}

func (t *bearerAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if t.host != "" {
		clone.Host = t.host
	}
	if t.token != "" {
		clone.Header.Set("Authorization", "Bearer "+t.token)
	}
	return t.base.RoundTrip(clone)
}

func TestBuiltinOAuthEndToEndMCPToolCall(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:        "builtin",
		PublicURL:       "https://mcp.example.com",
		ScopesSupported: []string{"mcp"},
		Builtin: config.BuiltinOAuthConfig{
			AdminPasswordEnv:    "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD",
			ClientID:            "gemini-web",
			AllowedRedirectURIs: []string{"https://gemini.google.com/callback"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
		},
	}

	builtinSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "gemini-web",
		ClientSecret:        "super-secret",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://gemini.google.com/callback"},
		ScopesSupported:     []string{"mcp"},
		AccessTokenTTL:      time.Hour,
		RefreshTokenTTL:     24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	deps.Auth = builtinSrv
	deps.OAuthServer = builtinSrv

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. RFC 9728 Protected Resource Metadata points authorization_servers to self (public_url)
	prReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	prReq.Host = "mcp.example.com"
	prRec := httptest.NewRecorder()
	handler.ServeHTTP(prRec, prReq)
	if prRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on protected-resource metadata, got %d", prRec.Code)
	}
	var prMeta oauthProtectedResourceMetadata
	if err := json.Unmarshal(prRec.Body.Bytes(), &prMeta); err != nil {
		t.Fatalf("decode protected-resource metadata: %v", err)
	}
	if len(prMeta.AuthorizationServers) != 1 || prMeta.AuthorizationServers[0] != "https://mcp.example.com" {
		t.Fatalf("expected self authorization_server, got %+v", prMeta)
	}

	// 2. RFC 8414 Authorization Server Metadata served at /.well-known/oauth-authorization-server
	asReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	asReq.Host = "mcp.example.com"
	asRec := httptest.NewRecorder()
	handler.ServeHTTP(asRec, asReq)
	if asRec.Code != http.StatusOK || !strings.Contains(asRec.Body.String(), "https://mcp.example.com/oauth/authorize") {
		t.Fatalf("unexpected authorization-server metadata: code=%d body=%s", asRec.Code, asRec.Body.String())
	}

	// 3. Unauthenticated /mcp returns 401 with WWW-Authenticate resource_metadata
	unauthReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
	unauthReq.Host = "mcp.example.com"
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /mcp, got %d", unauthRec.Code)
	}

	// 4. Complete Authorization Code + PKCE S256 flow
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/callback"},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {"e2e-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	getAuthReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
	getAuthReq.Host = "mcp.example.com"
	getAuthRec := httptest.NewRecorder()
	handler.ServeHTTP(getAuthRec, getAuthReq)
	if getAuthRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /oauth/authorize, got %d", getAuthRec.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range getAuthRec.Result().Cookies() {
		if c.Name == "workspace_mcp_oauth_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing CSRF cookie")
	}

	postForm := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/callback"},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {"e2e-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"csrf_token":            {csrfCookie.Value},
		"password":              {"owner-pass"},
		"decision":              {"approve"},
	}
	postAuthReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(postForm.Encode()))
	postAuthReq.Header.Set("Origin", "https://mcp.example.com")
	postAuthReq.Header.Set("Sec-Fetch-Site", "same-origin")
	postAuthReq.Host = "mcp.example.com"
	postAuthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postAuthReq.AddCookie(csrfCookie)
	postAuthRec := httptest.NewRecorder()
	handler.ServeHTTP(postAuthRec, postAuthReq)
	if postAuthRec.Code != http.StatusFound {
		t.Fatalf("expected 302 after authorize POST, got %d", postAuthRec.Code)
	}
	loc, err := url.Parse(postAuthRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("missing authorization code in redirect: %s", loc.String())
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/callback"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Host = "mcp.example.com"
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("gemini-web", "super-secret")
	tokRec := httptest.NewRecorder()
	handler.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/token, got %d (%s)", tokRec.Code, tokRec.Body.String())
	}
	var tokPayload struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokPayload); err != nil || tokPayload.AccessToken == "" {
		t.Fatalf("decode access_token: err=%v body=%s", err, tokRec.Body.String())
	}

	// 5. Connect real MCP client with minted Bearer token and call list_workspaces
	ts := httptest.NewServer(handler)
	defer ts.Close()

	httpClient := &http.Client{
		Transport: &bearerAuthTransport{
			base:  ts.Client().Transport,
			host:  "mcp.example.com",
			token: tokPayload.AccessToken,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "builtin-oauth-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect with builtin OAuth Bearer token failed: %v", err)
	}
	defer func() { _ = session.Close() }()

	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{Name: "list_workspaces"})
	if err != nil {
		t.Fatalf("CallTool list_workspaces failed: %v", err)
	}
	if len(res.Content) == 0 {
		t.Fatal("expected non-empty list_workspaces response")
	}
}

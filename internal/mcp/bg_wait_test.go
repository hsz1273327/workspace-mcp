package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestBGTaskWaitProgressNotificationAndPerClientTimeout(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/mcp-wait"
	if err := os.MkdirAll(filepath.Join(root, "github.com", "org", "mcp-wait"), 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	tasks := task.NewManager(guard, router, output, task.Limits{
		DefaultSyncTimeout:     5 * time.Second,
		MaxSyncTimeout:         10 * time.Second,
		MaxBGTasks:             4,
		DefaultBGTimeout:       30 * time.Second,
		MaxBGTimeout:           time.Minute,
		DefaultBGWaitTimeout:   2 * time.Second,
		MaxBGWaitTimeout:       5 * time.Second,
		BGWaitProgressInterval: 80 * time.Millisecond,
	})
	t.Cleanup(tasks.Shutdown)

	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Auth.LocalDevBypass = true

	authz := newTestAuthorizer(t, cfg, map[string]testClientPolicy{
		"short-wait-client": {
			Role:             security.RoleDeveloper,
			MaxBGWaitTimeout: 400 * time.Millisecond,
		},
	})

	srv, err := mustNewTestServer(t, Dependencies{
		Version:    "test",
		Config:     cfg,
		Workspace:  workspace.NewService(guard),
		Tasks:      tasks,
		Authorizer: authz,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	var (
		mu       sync.Mutex
		progress []*sdkmcp.ProgressNotificationParams
	)
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0"}, &sdkmcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *sdkmcp.ProgressNotificationClientRequest) {
			if req != nil && req.Params != nil {
				mu.Lock()
				progress = append(progress, req.Params)
				mu.Unlock()
			}
		},
	})

	st, ct := sdkmcp.NewInMemoryTransports()
	ctx := security.WithOAuthClientID(context.Background(), "short-wait-client")
	srvSession, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("srv.Connect: %v", err)
	}
	t.Cleanup(func() { _ = srvSession.Close() })
	cliSession, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() { _ = cliSession.Close() })

	started, err := tasks.StartBG(proj, proj, "sleep 3", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	t.Cleanup(func() { _, _ = tasks.KillBG(started.ID) })

	t0 := time.Now()
	callRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Meta: sdkmcp.Meta{"progressToken": "wait-tok-1"},
		Arguments: map[string]any{
			"action":           "wait",
			"id":               started.ID,
			"wait_timeout_sec": 30,
		},
	})
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("CallTool(bg_task wait) failed: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("expected non-error PollResult, got IsError=true: %+v", callRes.Content)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected per-client MaxBGWaitTimeout (400ms) to bound wait, took %v", elapsed)
	}
	if len(callRes.Content) == 0 {
		t.Fatalf("expected JSON content in PollResult")
	}
	tc, ok := callRes.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", callRes.Content[0])
	}
	var poll task.PollResult
	if err := json.Unmarshal([]byte(tc.Text), &poll); err != nil {
		t.Fatalf("unmarshal PollResult: %v (raw=%q)", err, tc.Text)
	}
	if poll.Task.Status != task.BGStatusRunning {
		t.Fatalf("expected running task status, got %q", poll.Task.Status)
	}

	mu.Lock()
	gotProgress := len(progress)
	mu.Unlock()
	if gotProgress < 1 {
		t.Fatalf("expected at least 1 MCP notifications/progress heartbeat, got %d", gotProgress)
	}
	for _, p := range progress {
		if p.ProgressToken != "wait-tok-1" {
			t.Fatalf("expected progressToken=wait-tok-1, got %v", p.ProgressToken)
		}
	}

	// Calling wait without a progressToken must succeed and emit zero progress notifications.
	mu.Lock()
	progress = nil
	mu.Unlock()
	noTokRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Arguments: map[string]any{
			"action":           "wait",
			"id":               started.ID,
			"wait_timeout_sec": 30,
		},
	})
	if err != nil || noTokRes.IsError {
		t.Fatalf("CallTool(bg_task wait without progressToken) failed: res=%+v err=%v", noTokRes, err)
	}
	mu.Lock()
	gotNoTok := len(progress)
	mu.Unlock()
	if gotNoTok != 0 {
		t.Fatalf("expected 0 progress notifications when no progressToken supplied, got %d", gotNoTok)
	}
}

func TestBGTaskWaitStreamableHTTPEndToEnd(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/http-wait"
	if err := os.MkdirAll(filepath.Join(root, "github.com", "org", "http-wait"), 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	tasks := task.NewManager(guard, router, output, task.Limits{
		DefaultSyncTimeout:     5 * time.Second,
		MaxSyncTimeout:         10 * time.Second,
		MaxBGTasks:             4,
		DefaultBGTimeout:       30 * time.Second,
		MaxBGTimeout:           time.Minute,
		DefaultBGWaitTimeout:   2 * time.Second,
		MaxBGWaitTimeout:       5 * time.Second,
		BGWaitProgressInterval: 100 * time.Millisecond,
	})
	t.Cleanup(tasks.Shutdown)

	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Server.AllowedHosts = []string{"mcp.example.com"}
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth = config.OAuthConfig{
		Provider:        "builtin",
		PublicURL:       "https://mcp.example.com",
		ScopesSupported: []string{"mcp"},
		Builtin: config.BuiltinOAuthConfig{
			AdminPasswordEnv:    "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD",
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"http-short-client": makeTestClientCfg(testClientPolicy{
					Role:             "developer",
					MaxBGWaitTimeout: 450 * time.Millisecond,
				}),
			},
		},
	}

	builtinSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "http-short-client", ClientSecret: "sec-http"},
		},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:     "test",
		Config:      cfg,
		Workspace:   workspace.NewService(guard),
		Tasks:       tasks,
		Auth:        builtinSrv,
		OAuthServer: builtinSrv,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	httpSrv := httptest.NewServer(handler)
	t.Cleanup(httpSrv.Close)

	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{
		"client_id":             {"http-short-client"},
		"redirect_uri":          {"https://client.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-http"},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
	getReq.Host = "mcp.example.com"
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == "workspace_mcp_oauth_csrf" {
			csrfCookie = c
			break
		}
	}
	if csrfCookie == nil {
		t.Fatalf("missing oauth csrf cookie")
	}
	form := url.Values{
		"client_id":             {"http-short-client"},
		"redirect_uri":          {"https://client.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-http"},
		"csrf_token":            {csrfCookie.Value},
		"decision":              {"approve"},
		"password":              {"owner-pass"},
	}
	postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	postReq.Header.Set("Sec-Fetch-Site", "same-origin")
	postReq.Host = "mcp.example.com"
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(csrfCookie)
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	loc, _ := url.Parse(postRec.Header().Get("Location"))
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {"https://client.example.com/cb"},
		"client_id":     {"http-short-client"},
		"client_secret": {"sec-http"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Host = "mcp.example.com"
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	handler.ServeHTTP(tokRec, tokReq)
	var tokResp map[string]any
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("unmarshal token: %v", err)
	}
	token, _ := tokResp["access_token"].(string)
	if token == "" {
		t.Fatalf("expected non-empty access token, body=%s", tokRec.Body.String())
	}

	var (
		mu       sync.Mutex
		progress []*sdkmcp.ProgressNotificationParams
	)
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "http-test-client", Version: "1.0"}, &sdkmcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *sdkmcp.ProgressNotificationClientRequest) {
			if req != nil && req.Params != nil {
				mu.Lock()
				progress = append(progress, req.Params)
				mu.Unlock()
			}
		},
	})
	httpClient := &http.Client{
		Transport: &bearerAuthTransport{
			base:  httpSrv.Client().Transport,
			host:  "mcp.example.com",
			token: token,
		},
	}
	sess, err := client.Connect(context.Background(), &sdkmcp.StreamableClientTransport{
		Endpoint:   httpSrv.URL + "/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport connect: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })

	started, err := tasks.StartBG(proj, proj, "sleep 3", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	t.Cleanup(func() { _, _ = tasks.KillBG(started.ID) })

	t0 := time.Now()
	callRes, err := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Meta: sdkmcp.Meta{"progressToken": "http-tok-1"},
		Arguments: map[string]any{
			"action":           "wait",
			"id":               started.ID,
			"wait_timeout_sec": 30,
		},
	})
	elapsed := time.Since(t0)
	if err != nil || callRes.IsError {
		t.Fatalf("Streamable HTTP CallTool(bg_task wait) failed: res=%+v err=%v", callRes, err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected OAuth per-client max_bg_wait_timeout (450ms) over HTTP, took %v", elapsed)
	}
	mu.Lock()
	gotProgress := len(progress)
	mu.Unlock()
	if gotProgress < 1 {
		t.Fatalf("expected >=1 Streamable HTTP SSE progress notification, got %d", gotProgress)
	}
	for _, p := range progress {
		if p.ProgressToken != "http-tok-1" {
			t.Fatalf("expected progressToken=http-tok-1, got %v", p.ProgressToken)
		}
	}
}

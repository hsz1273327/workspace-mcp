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

	guard, err := security.NewPathGuard(root, nil)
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

	authz, err := security.NewClientAuthorizer(map[string]security.ClientPolicy{
		"short-wait-client": {
			Role:             security.RoleDeveloper,
			MaxBGWaitTimeout: 400 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer: %v", err)
	}

	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Auth.LocalDevBypass = true

	srv, err := NewServer(Dependencies{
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
	snapshot := append([]*sdkmcp.ProgressNotificationParams(nil), progress...)
	mu.Unlock()
	if len(snapshot) < 1 {
		t.Fatalf("expected at least 1 MCP notifications/progress heartbeat, got %d", len(snapshot))
	}
	for _, p := range snapshot {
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

	// wait_timeout_sec=0 must perform an immediate non-blocking poll.
	pollStart := time.Now()
	zeroRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Arguments: map[string]any{
			"action":           "wait",
			"id":               started.ID,
			"wait_timeout_sec": 0,
		},
	})
	if err != nil || zeroRes.IsError {
		t.Fatalf("CallTool(bg_task wait_timeout_sec=0) failed: res=%+v err=%v", zeroRes, err)
	}
	if time.Since(pollStart) > 400*time.Millisecond {
		t.Fatalf("expected immediate non-blocking poll for wait_timeout_sec=0, took %v", time.Since(pollStart))
	}

	// Negative wait_timeout_sec must be rejected.
	negRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Arguments: map[string]any{
			"action":           "wait",
			"id":               started.ID,
			"wait_timeout_sec": -1,
		},
	})
	if err == nil && (negRes == nil || !negRes.IsError) {
		t.Fatalf("expected negative wait_timeout_sec to be rejected, got res=%+v err=%v", negRes, err)
	}

	// Huge wait_timeout_sec that would overflow time.Duration*time.Second must clamp safely.
	overflowRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Arguments: map[string]any{
			"action":           "wait",
			"id":               started.ID,
			"wait_timeout_sec": 10000000000,
		},
	})
	if err != nil || overflowRes.IsError {
		t.Fatalf("CallTool(bg_task huge wait_timeout_sec) failed: res=%+v err=%v", overflowRes, err)
	}

	// Omitted wait_timeout_sec without progressToken must still be bounded by per-client MaxBGWaitTimeout (400ms).
	tOmit := time.Now()
	omitRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Arguments: map[string]any{
			"action": "wait",
			"id":     started.ID,
		},
	})
	omitElapsed := time.Since(tOmit)
	if err != nil || omitRes.IsError {
		t.Fatalf("CallTool(bg_task omitted wait_timeout_sec) failed: res=%+v err=%v", omitRes, err)
	}
	if omitElapsed > 1200*time.Millisecond {
		t.Fatalf("expected omitted wait_timeout_sec to be bounded by per-client cap (400ms), took %v", omitElapsed)
	}

	// raw_output=true during a heartbeat wait must preserve raw carriage-return bytes while emitting progress.
	rawStart, err := tasks.StartBG(proj, proj, "printf 'a\\rb\\n'; sleep 0.5", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG(raw): %v", err)
	}
	t.Cleanup(func() { _, _ = tasks.KillBG(rawStart.ID) })
	mu.Lock()
	beforeRaw := len(progress)
	mu.Unlock()
	rawRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Meta: sdkmcp.Meta{"progressToken": "tok-raw"},
		Arguments: map[string]any{
			"action":           "wait",
			"id":               rawStart.ID,
			"wait_timeout_sec": 1,
			"raw_output":       true,
		},
	})
	if err != nil || rawRes.IsError {
		t.Fatalf("CallTool(bg_task raw_output=true) failed: res=%+v err=%v", rawRes, err)
	}
	rawText := rawRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(rawText, "\\r") {
		t.Fatalf("expected raw CR byte in raw_output=true result, got: %s", rawText)
	}
	mu.Lock()
	afterRaw := len(progress)
	mu.Unlock()
	if afterRaw <= beforeRaw {
		t.Fatalf("expected progress notifications during raw_output=true heartbeat wait (before=%d after=%d)", beforeRaw, afterRaw)
	}
}

func TestBGTaskWaitStreamableHTTPEndToEnd(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/http-wait"
	if err := os.MkdirAll(filepath.Join(root, "github.com", "org", "http-wait"), 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, nil)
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
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"http-short-client": {
					Role:             "developer",
					MaxBGWaitTimeout: config.Duration{Duration: 450 * time.Millisecond},
				},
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
	handler, err := NewHTTPHandler(Dependencies{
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
		"password":              {"owner-pass"},
	}
	postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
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
	snapshot := append([]*sdkmcp.ProgressNotificationParams(nil), progress...)
	mu.Unlock()
	if len(snapshot) < 1 {
		t.Fatalf("expected >=1 Streamable HTTP SSE progress notification, got %d", len(snapshot))
	}
	for _, p := range snapshot {
		if p.ProgressToken != "http-tok-1" {
			t.Fatalf("expected progressToken=http-tok-1, got %v", p.ProgressToken)
		}
	}
}

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func issueTestOAuthToken(t *testing.T, handler http.Handler, clientID, clientSecret string) string {
	t.Helper()
	verifier := "test-pkce-verifier-" + clientID + "-0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://client.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-" + clientID},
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
		t.Fatalf("missing csrf cookie for %s", clientID)
	}
	form := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://client.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-" + clientID},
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
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("missing auth code for %s (status=%d)", clientID, postRec.Code)
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://client.example.com/cb"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Host = "mcp.example.com"
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	handler.ServeHTTP(tokRec, tokReq)
	var tokResp map[string]any
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("unmarshal token for %s: %v", clientID, err)
	}
	tok, _ := tokResp["access_token"].(string)
	if tok == "" {
		t.Fatalf("empty access_token for %s: %+v", clientID, tokResp)
	}
	return tok
}

func connectOAuthSession(t *testing.T, httpSrv *httptest.Server, token string) (*sdkmcp.ClientSession, func()) {
	t.Helper()
	httpClient := &http.Client{
		Transport: &bearerAuthTransport{
			base:  httpSrv.Client().Transport,
			host:  "mcp.example.com",
			token: token,
		},
	}
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "outbox-test", Version: "1.0.0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	sess, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             httpSrv.URL + "/mcp",
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		cancel()
		t.Fatalf("connect OAuth session: %v", err)
	}
	return sess, func() {
		_ = sess.Close()
		cancel()
	}
}

func TestConditionalOutboxToolRegistration(t *testing.T) {
	deps1 := newTestDeps(t, true)
	sess1, cleanup1 := connectTestSession(t, deps1)
	names1 := toolNamesSet(t, sess1)
	cleanup1()
	if names1["export_asset"] || names1["sync_outbox"] {
		t.Fatalf("expected export_asset & sync_outbox absent when outbox_dir is empty, got %+v", names1)
	}

	deps2 := newTestDeps(t, true)
	deps2.Config.Assets.OutboxDir = t.TempDir()
	sess2, cleanup2 := connectTestSession(t, deps2)
	names2 := toolNamesSet(t, sess2)
	cleanup2()
	if !names2["export_asset"] || !names2["list_inbox"] || !names2["import_asset"] {
		t.Fatalf("expected export_asset, list_inbox, import_asset registered when outbox_dir is set")
	}
	if names2["sync_outbox"] {
		t.Fatal("expected sync_outbox NOT registered when outbox_sync_url is empty")
	}

	deps3 := newTestDeps(t, true)
	deps3.Config.Assets.OutboxDir = t.TempDir()
	deps3.Config.Assets.OutboxSyncURL = "http://127.0.0.1:5572/sync/copy"
	sess3, cleanup3 := connectTestSession(t, deps3)
	names3 := toolNamesSet(t, sess3)
	cleanup3()
	if !names3["export_asset"] || !names3["sync_outbox"] {
		t.Fatalf("expected both export_asset and sync_outbox registered")
	}
}

func TestOutboxRBACCrossRepoAndAsyncSyncEndToEnd(t *testing.T) {
	t.Setenv("TEST_RCLONE_PASS", "super-secret-rcd")

	var statusPolls atomic.Int32
	mockRclone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "rclone" || pass != "super-secret-rcd" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/copy":
			_, _ = w.Write([]byte("{\"jobid\":42}"))
		case "/job/status":
			n := statusPolls.Add(1)
			if n == 1 {
				_, _ = w.Write([]byte("{\"finished\":false,\"success\":false}"))
				return
			}
			_, _ = w.Write([]byte("{\"finished\":true,\"success\":true,\"duration\":0.35}"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockRclone.Close()

	deps := newTestDeps(t, true)
	root := deps.Config.Workspace.Root
	inboxDir := t.TempDir()
	outboxDir := t.TempDir()

	repoA := filepath.Join(root, "github.com", "acme", "repo-a")
	repoB := filepath.Join(root, "github.com", "acme", "repo-b")
	for _, d := range []string{repoA, repoB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(inboxDir, "human-brief.txt"), []byte("brief"), 0o644); err != nil {
		t.Fatalf("write inbox: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoA, "build.txt"), []byte("v0.4.0-artifact"), 0o644); err != nil {
		t.Fatalf("write repo-a artifact: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoB, "secret.txt"), []byte("repo-b-file"), 0o644); err != nil {
		t.Fatalf("write repo-b file: %v", err)
	}

	var logBuf bytes.Buffer
	deps.Logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:  "builtin",
		PublicURL: "https://mcp.example.com",
		Builtin: config.BuiltinOAuthConfig{
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"admin-default": {
					Role: "admin",
				},
				"writer-bot": {
					Role:                  "developer",
					AllowSharedSpaceWrite: true,
					AllowedProjects:       []string{"github.com/acme/repo-a"},
				},
				"reader-bot": {
					Role:            "developer",
					AllowedProjects: []string{"github.com/acme/repo-b"},
				},
			},
		},
	}
	deps.Config.Assets = config.AssetsConfig{
		InboxDir:             inboxDir,
		MaxImportBytes:       1024 * 1024,
		SyncURL:              mockRclone.URL + "/sync/copy",
		SyncBasicAuthUser:    "rclone",
		SyncBasicAuthPassEnv: "TEST_RCLONE_PASS",
		SyncTimeout:          config.Duration{Duration: 10 * time.Second},
		OutboxDir:            outboxDir,
		MaxExportBytes:       1024 * 1024,
		OutboxSyncURL:        mockRclone.URL + "/sync/copy",
		OutboxSyncPayload:    "{\"srcFs\":\"/assets-outbox\",\"dstFs\":\"gdrive:outbox\",\"_async\":true}",
		OutboxSyncTimeout:    config.Duration{Duration: 10 * time.Second},
	}

	builtinOAuth, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "admin-default", ClientSecret: "sec-admin"},
			{ClientID: "writer-bot", ClientSecret: "sec-writer"},
			{ClientID: "reader-bot", ClientSecret: "sec-reader"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	deps.Auth = builtinOAuth
	deps.OAuthServer = builtinOAuth

	handler, err := NewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()

	adminTok := issueTestOAuthToken(t, handler, "admin-default", "sec-admin")
	writerTok := issueTestOAuthToken(t, handler, "writer-bot", "sec-writer")
	readerTok := issueTestOAuthToken(t, handler, "reader-bot", "sec-reader")

	aliasA := security.WorkspaceAlias("github.com/acme/repo-a")
	aliasB := security.WorkspaceAlias("github.com/acme/repo-b")

	adminSess, closeAdmin := connectOAuthSession(t, httpSrv, adminTok)
	defer closeAdmin()
	adminTools := toolNamesSet(t, adminSess)
	if adminTools["export_asset"] || adminTools["sync_outbox"] {
		t.Fatalf("expected export_asset and sync_outbox hidden for admin-default without allow_shared_space_write")
	}
	if _, err := adminSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "export_asset",
		Arguments: map[string]any{
			"source": aliasA + "/build.txt",
			"dest":   "shared/build.txt",
		},
	}); err == nil {
		t.Fatal("expected export_asset call by admin-default to be denied")
	}

	writerSess, closeWriter := connectOAuthSession(t, httpSrv, writerTok)
	defer closeWriter()
	writerTools := toolNamesSet(t, writerSess)
	if !writerTools["export_asset"] || !writerTools["sync_outbox"] {
		t.Fatalf("expected writer-bot to see export_asset and sync_outbox")
	}
	expRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "export_asset",
		Arguments: map[string]any{
			"source": aliasA + "/build.txt",
			"dest":   "shared/build.txt",
		},
	})
	if err != nil || expRes.IsError {
		t.Fatalf("writer-bot export_asset failed: res=%+v err=%v", expRes, err)
	}
	if deniedRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "export_asset",
		Arguments: map[string]any{
			"source": aliasB + "/secret.txt",
			"dest":   "shared/secret.txt",
		},
	}); err == nil && (deniedRes == nil || !deniedRes.IsError) {
		t.Fatalf("expected writer-bot export_asset from repo-b to be denied by allowed_projects, got res=%+v", deniedRes)
	}
	trigRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "sync_outbox"})
	if err != nil || trigRes.IsError {
		t.Fatalf("sync_outbox trigger failed: res=%+v err=%v", trigRes, err)
	}
	tc, ok := trigRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(tc.Text, "\"job_id\":42") {
		t.Fatalf("unexpected sync_outbox trigger output: %+v", trigRes.Content)
	}
	pollRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "sync_outbox",
		Arguments: map[string]any{"job_id": 42},
	})
	if err != nil || pollRes.IsError {
		t.Fatalf("sync_outbox poll 1 failed: res=%+v err=%v", pollRes, err)
	}
	pollRes2, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "sync_outbox",
		Arguments: map[string]any{"job_id": 42},
	})
	if err != nil || pollRes2.IsError {
		t.Fatalf("sync_outbox poll 2 failed: res=%+v err=%v", pollRes2, err)
	}
	if tc2, ok := pollRes2.Content[0].(*sdkmcp.TextContent); !ok || !strings.Contains(tc2.Text, "\"success\":true") {
		t.Fatalf("unexpected sync_outbox poll 2 output: %+v", pollRes2.Content)
	}

	readerSess, closeReader := connectOAuthSession(t, httpSrv, readerTok)
	defer closeReader()
	listRes, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "list_inbox"})
	if err != nil || listRes.IsError {
		t.Fatalf("reader-bot list_inbox failed: res=%+v err=%v", listRes, err)
	}
	listText := listRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(listText, "human-brief.txt") || !strings.Contains(listText, "outbox/shared/build.txt") {
		t.Fatalf("expected both inbox and outbox entries in list_inbox, got %s", listText)
	}
	impRes, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "import_asset",
		Arguments: map[string]any{
			"source": "outbox/shared/build.txt",
			"dest":   aliasB + "/imported/build.txt",
		},
	})
	if err != nil || impRes.IsError {
		t.Fatalf("reader-bot import_asset(outbox/...) failed: res=%+v err=%v", impRes, err)
	}
	got, err := os.ReadFile(filepath.Join(repoB, "imported", "build.txt"))
	if err != nil || string(got) != "v0.4.0-artifact" {
		t.Fatalf("imported file mismatch: got=%q err=%v", string(got), err)
	}

	entries := parseAuditEntries(t, logBuf.String())
	foundDeniedWithProject := false
	for _, e := range entries {
		if e.ClientID == "admin-default" && e.ToolName == "export_asset" && e.Status == "denied" && e.Project == "github.com/acme/repo-a" {
			foundDeniedWithProject = true
			break
		}
	}
	if !foundDeniedWithProject {
		t.Fatalf("expected audit entry for denied admin-default export_asset with project=github.com/acme/repo-a; got %+v", entries)
	}
}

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
	if names1["shared_assets"] {
		t.Fatalf("expected shared_assets absent when inbox_dir and outbox_dir are empty, got %+v", names1)
	}

	deps2 := newTestDeps(t, true)
	deps2.Config.Sideload.Assets.OutboxDir = t.TempDir()
	sess2, cleanup2 := connectTestSession(t, deps2)
	names2 := toolNamesSet(t, sess2)
	if !names2["shared_assets"] {
		cleanup2()
		t.Fatalf("expected shared_assets registered when outbox_dir is set")
	}
	syncOutboxRes, syncOutboxErr := sess2.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "shared_assets",
		Arguments: map[string]any{"action": "sync", "target": "outbox"},
	})
	cleanup2()
	if syncOutboxErr == nil && (syncOutboxRes == nil || !syncOutboxRes.IsError) {
		t.Fatal("expected shared_assets(action=sync, target=outbox) to fail when outbox_sync_url is empty")
	}

	deps3 := newTestDeps(t, true)
	deps3.Config.Sideload.Assets.OutboxDir = t.TempDir()
	deps3.Config.Sideload.Assets.OutboxSyncURL = "http://127.0.0.1:5572/sync/copy"
	sess3, cleanup3 := connectTestSession(t, deps3)
	names3 := toolNamesSet(t, sess3)
	cleanup3()
	if !names3["shared_assets"] {
		t.Fatalf("expected shared_assets registered when outbox_dir and outbox_sync_url are set")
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
			AdminPasswordEnv:    "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD",
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"reviewer-a": makeTestClientCfg(testClientPolicy{
					Role: "reviewer",
				}),
				"writer-bot": makeTestClientCfg(testClientPolicy{
					Role:                  "developer",
					AllowSharedSpaceWrite: true,
					AllowedProjects:       []string{"github.com/acme/repo-a"},
				}),
				"reviewer-b": makeTestClientCfg(testClientPolicy{
					Role:            "reviewer",
					AllowedProjects: []string{"github.com/acme/repo-b"},
				}),
			},
		},
	}
	deps.Config.Sideload.Assets = config.AssetsConfig{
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
			{ClientID: "reviewer-a", ClientSecret: "sec-rev-a"},
			{ClientID: "writer-bot", ClientSecret: "sec-writer"},
			{ClientID: "reviewer-b", ClientSecret: "sec-rev-b"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	deps.Auth = builtinOAuth
	deps.OAuthServer = builtinOAuth

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()

	adminTok := issueTestOAuthToken(t, handler, "reviewer-a", "sec-rev-a")
	writerTok := issueTestOAuthToken(t, handler, "writer-bot", "sec-writer")
	readerTok := issueTestOAuthToken(t, handler, "reviewer-b", "sec-rev-b")

	aliasA := security.WorkspaceAlias("github.com/acme/repo-a")
	aliasB := security.WorkspaceAlias("github.com/acme/repo-b")

	adminSess, closeAdmin := connectOAuthSession(t, httpSrv, adminTok)
	defer closeAdmin()
	adminTools := toolNamesSet(t, adminSess)
	if !adminTools["shared_assets"] {
		t.Fatalf("expected shared_assets visible to reviewer for action=list")
	}
	if expDenied, err := adminSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "shared_assets",
		Arguments: map[string]any{
			"action": "export",
			"source": aliasA + "/build.txt",
			"dest":   "shared/build.txt",
		},
	}); err == nil && (expDenied == nil || !expDenied.IsError) {
		t.Fatal("expected shared_assets(action=export) by reviewer-a to be denied")
	}
	if impDenied, err := adminSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "shared_assets",
		Arguments: map[string]any{
			"action": "import",
			"source": "human-brief.txt",
			"dest":   aliasA + "/brief.txt",
		},
	}); err == nil && (impDenied == nil || !impDenied.IsError) {
		t.Fatal("expected shared_assets(action=import) by reviewer-a to be denied")
	}

	writerSess, closeWriter := connectOAuthSession(t, httpSrv, writerTok)
	defer closeWriter()
	writerTools := toolNamesSet(t, writerSess)
	if !writerTools["shared_assets"] {
		t.Fatalf("expected writer-bot to see shared_assets")
	}
	expRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "shared_assets",
		Arguments: map[string]any{
			"action": "export",
			"source": aliasA + "/build.txt",
			"dest":   "shared/build.txt",
		},
	})
	if err != nil || expRes.IsError {
		t.Fatalf("writer-bot shared_assets(export) failed: res=%+v err=%v", expRes, err)
	}
	if deniedRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "shared_assets",
		Arguments: map[string]any{
			"action": "export",
			"source": aliasB + "/secret.txt",
			"dest":   "shared/secret.txt",
		},
	}); err == nil && (deniedRes == nil || !deniedRes.IsError) {
		t.Fatalf("expected writer-bot shared_assets(export) from repo-b to be denied by allowed_projects, got res=%+v", deniedRes)
	}
	trigRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "shared_assets",
		Arguments: map[string]any{"action": "sync", "target": "outbox"},
	})
	if err != nil || trigRes.IsError {
		t.Fatalf("shared_assets(sync, outbox) trigger failed: res=%+v err=%v", trigRes, err)
	}
	tc, ok := trigRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(tc.Text, "\"job_id\":42") {
		t.Fatalf("unexpected shared_assets(sync, outbox) trigger output: %+v", trigRes.Content)
	}
	pollRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "shared_assets",
		Arguments: map[string]any{"action": "sync", "target": "outbox", "job_id": 42},
	})
	if err != nil || pollRes.IsError {
		t.Fatalf("shared_assets(sync, outbox) poll 1 failed: res=%+v err=%v", pollRes, err)
	}
	pollRes2, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "shared_assets",
		Arguments: map[string]any{"action": "sync", "target": "outbox", "job_id": 42},
	})
	if err != nil || pollRes2.IsError {
		t.Fatalf("shared_assets(sync, outbox) poll 2 failed: res=%+v err=%v", pollRes2, err)
	}
	if tc2, ok := pollRes2.Content[0].(*sdkmcp.TextContent); !ok || !strings.Contains(tc2.Text, "\"success\":true") {
		t.Fatalf("unexpected shared_assets(sync, outbox) poll 2 output: %+v", pollRes2.Content)
	}

	readerSess, closeReader := connectOAuthSession(t, httpSrv, readerTok)
	defer closeReader()
	listRes, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "shared_assets",
		Arguments: map[string]any{"action": "list"},
	})
	if err != nil || listRes.IsError {
		t.Fatalf("reader-bot shared_assets(list) failed: res=%+v err=%v", listRes, err)
	}
	listText := listRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(listText, "human-brief.txt") || !strings.Contains(listText, "outbox/shared/build.txt") {
		t.Fatalf("expected both inbox and outbox entries in shared_assets(list), got %s", listText)
	}
	impRes, err := writerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "shared_assets",
		Arguments: map[string]any{
			"action": "import",
			"source": "outbox/shared/build.txt",
			"dest":   aliasA + "/imported/build.txt",
		},
	})
	if err != nil || impRes.IsError {
		t.Fatalf("writer-bot shared_assets(import, outbox/...) failed: res=%+v err=%v", impRes, err)
	}
	got, err := os.ReadFile(filepath.Join(repoA, "imported", "build.txt"))
	if err != nil || string(got) != "v0.4.0-artifact" {
		t.Fatalf("imported file mismatch: got=%q err=%v", string(got), err)
	}

	entries := parseAuditEntries(t, logBuf.String())
	foundDeniedWithProject := false
	for _, e := range entries {
		if e.ClientID == "reviewer-a" && e.ToolName == "shared_assets" && e.Status == "denied" && e.Project == "github.com/acme/repo-a" {
			foundDeniedWithProject = true
			break
		}
	}
	if !foundDeniedWithProject {
		t.Fatalf("expected audit entry for denied reviewer-a shared_assets(export) with project=github.com/acme/repo-a; got %+v", entries)
	}
}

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
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type auditLogEntry struct {
	Msg        string `json:"msg"`
	ClientID   string `json:"client_id"`
	ToolName   string `json:"tool_name"`
	Project    string `json:"project"`
	Status     string `json:"status"`
	DurationMs *int64 `json:"duration_ms"`
}

func parseAuditEntries(t *testing.T, raw string) []auditLogEntry {
	t.Helper()
	var entries []auditLogEntry
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e auditLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		if e.Msg == "mcp tool call" {
			entries = append(entries, e)
		}
	}
	return entries
}

func TestToolAuditLoggingStatusesAndRedaction(t *testing.T) {
	deps := newTestDeps(t, true)
	root := deps.Config.Workspace.Root

	repoA := filepath.Join(root, "github.com", "org", "repo-a")
	repoB := filepath.Join(root, "github.com", "org", "repo-b")
	for _, dir := range []string{repoA, repoB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
			t.Fatalf("write README: %v", err)
		}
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
				"reader-a": makeTestClientCfg(testClientPolicy{
					Role:            "reviewer",
					AllowedProjects: []string{"github.com/org/repo-a"},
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
			{ClientID: "reader-a", ClientSecret: "sec-a"},
		},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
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
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()

	// Mint token for reader-a
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := url.Values{
		"client_id":             {"reader-a"},
		"redirect_uri":          {"https://client.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-audit"},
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
	form := url.Values{
		"client_id":             {"reader-a"},
		"redirect_uri":          {"https://client.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-audit"},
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

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://client.example.com/cb"},
		"client_id":     {"reader-a"},
		"client_secret": {"sec-a"},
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
	accessToken := tokResp["access_token"].(string)

	httpClient := &http.Client{
		Transport: &bearerAuthTransport{
			base:  httpSrv.Client().Transport,
			host:  "mcp.example.com",
			token: accessToken,
		},
	}
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "audit-test", Version: "1.0.0"}, nil)
	sess, err := client.Connect(context.Background(), &sdkmcp.StreamableClientTransport{
		Endpoint:   httpSrv.URL + "/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	aliasA := security.WorkspaceAlias("github.com/org/repo-a")

	// 1. OK (non-project tool)
	if _, err := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "list_workspaces"}); err != nil {
		t.Fatalf("list_workspaces: %v", err)
	}
	// 2. OK (project tool via ws_ alias)
	if _, err := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": aliasA + "/README.md"},
	}); err != nil {
		t.Fatalf("read_file: %v", err)
	}
	// 3. Denied (tool-level RBAC) with secret in payload that must NEVER be logged
	_, _ = sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "run_bash",
		Arguments: map[string]any{"work_dir": aliasA, "script": "echo SUPER_SECRET_PAYLOAD_12345"},
	})
	// 4. Denied (project-level RBAC)
	_, _ = sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "github.com/org/repo-b/README.md"},
	})
	// 5. Error (nonexistent file in allowed project)
	_, _ = sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": aliasA + "/does-not-exist.txt"},
	})

	rawLogs := logBuf.String()
	if strings.Contains(rawLogs, "SUPER_SECRET_PAYLOAD_12345") || strings.Contains(rawLogs, accessToken) {
		t.Fatalf("audit logs leaked secret payload or bearer token:\n%s", rawLogs)
	}

	entries := parseAuditEntries(t, rawLogs)
	if len(entries) != 5 {
		t.Fatalf("expected 5 audit entries, got %d:\n%s", len(entries), rawLogs)
	}

	want := []struct {
		tool    string
		project string
		status  string
	}{
		{"list_workspaces", "", "ok"},
		{"read_file", "github.com/org/repo-a", "ok"},
		{"run_bash", "github.com/org/repo-a", "denied"},
		{"read_file", "github.com/org/repo-b", "denied"},
		{"read_file", "github.com/org/repo-a", "error"},
	}

	for i, w := range want {
		got := entries[i]
		if got.ClientID != "reader-a" {
			t.Errorf("entry[%d]: client_id=%q, want reader-a", i, got.ClientID)
		}
		if got.ToolName != w.tool || got.Project != w.project || got.Status != w.status {
			t.Errorf("entry[%d]: got tool=%q project=%q status=%q, want tool=%q project=%q status=%q",
				i, got.ToolName, got.Project, got.Status, w.tool, w.project, w.status)
		}
		if got.DurationMs == nil || *got.DurationMs < 0 {
			t.Errorf("entry[%d]: invalid duration_ms=%v", i, got.DurationMs)
		}
	}
}

func TestToolAuditLoggingWithoutRBAC(t *testing.T) {
	deps := newTestDeps(t, true)
	var logBuf bytes.Buffer
	deps.Logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "local-test", Version: "1.0.0"}, nil)
	sess, err := client.Connect(context.Background(), &sdkmcp.StreamableClientTransport{
		Endpoint:   httpSrv.URL + "/mcp",
		HTTPClient: httpSrv.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if _, err := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "list_workspaces"}); err != nil {
		t.Fatalf("list_workspaces: %v", err)
	}

	entries := parseAuditEntries(t, logBuf.String())
	if len(entries) != 1 {
		t.Fatalf("expected 1 audit entry without RBAC, got %d: %s", len(entries), logBuf.String())
	}
	if entries[0].ToolName != "list_workspaces" || entries[0].Status != "ok" || entries[0].ClientID != "" {
		t.Errorf("unexpected audit entry: %+v", entries[0])
	}
}

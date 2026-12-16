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
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestPerClientRBACToolsAndProjectsEndToEnd(t *testing.T) {
	deps := newTestDeps(t, true)
	root := deps.Config.Workspace.Root

	// Create two repositories: repo-a and repo-b
	repoA := filepath.Join(root, "github.com", "org", "repo-a")
	repoB := filepath.Join(root, "github.com", "org", "repo-b")
	for _, dir := range []string{repoA, repoB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello from "+filepath.Base(dir)+"\n"), 0o644); err != nil {
			t.Fatalf("write README: %v", err)
		}
	}

	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Auth.LocalDevBypass = false
	// Per-client RBAC is only valid with auth.mode=oauth + builtin provider; Cloudflare
	// Access tokens carry no built-in client_id and are covered by config validation.
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.CloudflareAccess = config.CloudflareAccessConfig{
		TeamDomain: "https://team.cloudflareaccess.com",
		Audience:   "cf-aud",
	}
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:        "builtin",
		PublicURL:       "https://mcp.example.com",
		ScopesSupported: []string{"mcp"},
		Builtin: config.BuiltinOAuthConfig{
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"reader-a": {
					Role:            "reviewer",
					AllowedProjects: []string{"github.com/org/repo-a"},
				},
				"dev-b": {
					Role:            "developer",
					DeniedTools:     []string{"devcontainer_control"},
					AllowedProjects: []string{"github.com/org/repo-b"},
				},
				"reviewer-open": {
					Role: "reviewer",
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
			{ClientID: "reader-a", ClientSecret: "sec-a"},
			{ClientID: "dev-b", ClientSecret: "sec-b"},
			{ClientID: "reviewer-open", ClientSecret: "sec-rev"},
		},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	cfVerifier, err := security.NewCFJWTVerifier(security.AuthOptions{
		TeamDomain: "https://team.cloudflareaccess.com",
		Audience:   "cf-aud",
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	multiAuth, err := security.NewMultiAuthVerifier(cfVerifier, builtinSrv)
	if err != nil {
		t.Fatalf("NewMultiAuthVerifier: %v", err)
	}

	deps.Auth = multiAuth
	deps.OAuthServer = builtinSrv

	handler, err := NewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()

	mintToken := func(clientID, secret string) string {
		t.Helper()
		verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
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
		if getRec.Code != http.StatusOK {
			t.Fatalf("authorize GET for %s: %d", clientID, getRec.Code)
		}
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
		if postRec.Code != http.StatusFound {
			t.Fatalf("authorize POST for %s: %d", clientID, postRec.Code)
		}
		loc, _ := url.Parse(postRec.Header().Get("Location"))
		code := loc.Query().Get("code")

		tokForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://client.example.com/cb"},
			"client_id":     {clientID},
			"client_secret": {secret},
			"code_verifier": {verifier},
		}
		tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
		tokReq.Host = "mcp.example.com"
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokRec := httptest.NewRecorder()
		handler.ServeHTTP(tokRec, tokReq)
		if tokRec.Code != http.StatusOK {
			t.Fatalf("token POST for %s: %d body=%s", clientID, tokRec.Code, tokRec.Body.String())
		}
		var tokResp map[string]any
		if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
			t.Fatalf("unmarshal token: %v", err)
		}
		return tokResp["access_token"].(string)
	}

	connectClient := func(token string) *sdkmcp.ClientSession {
		t.Helper()
		httpClient := &http.Client{
			Transport: &bearerAuthTransport{
				base:  httpSrv.Client().Transport,
				host:  "mcp.example.com",
				token: token,
			},
		}
		client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
		sess, err := client.Connect(context.Background(), &sdkmcp.StreamableClientTransport{
			Endpoint:   httpSrv.URL + "/mcp",
			HTTPClient: httpClient,
		}, nil)
		if err != nil {
			t.Fatalf("connect MCP client: %v", err)
		}
		t.Cleanup(func() { _ = sess.Close() })
		return sess
	}

	readerSess := connectClient(mintToken("reader-a", "sec-a"))
	devSess := connectClient(mintToken("dev-b", "sec-b"))
	revOpenSess := connectClient(mintToken("reviewer-open", "sec-rev"))

	// 1. Verify tools/list dynamic filtering per client (also proves MultiAuthVerifier propagated client_id)
	readerTools, err := readerSess.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("reader ListTools: %v", err)
	}
	readerToolSet := make(map[string]bool)
	for _, tool := range readerTools.Tools {
		readerToolSet[tool.Name] = true
	}
	if !readerToolSet["read_file"] || !readerToolSet["list_workspaces"] {
		t.Fatalf("expected reader-a to see read_file and list_workspaces, got %v", readerToolSet)
	}
	if readerToolSet["run_bash"] || readerToolSet["run_control_cli"] || readerToolSet["clone_repo"] {
		t.Fatalf("expected reader-a NOT to see mutating/execution tools, got %v", readerToolSet)
	}

	devTools, err := devSess.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("dev ListTools: %v", err)
	}
	devToolSet := make(map[string]bool)
	for _, tool := range devTools.Tools {
		devToolSet[tool.Name] = true
	}
	if !devToolSet["run_bash"] || !devToolSet["start_bg"] || !devToolSet["run_control_cli"] || !devToolSet["clone_repo"] {
		t.Fatalf("expected dev-b (unique developer) to see run_bash, start_bg, run_control_cli, and clone_repo, got %v", devToolSet)
	}
	if devToolSet["devcontainer_control"] {
		t.Fatalf("expected dev-b NOT to see denied tool devcontainer_control, got %v", devToolSet)
	}

	revOpenTools, err := revOpenSess.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("reviewer-open ListTools: %v", err)
	}
	revOpenToolSet := make(map[string]bool)
	for _, tool := range revOpenTools.Tools {
		revOpenToolSet[tool.Name] = true
	}
	if !revOpenToolSet["read_file"] || revOpenToolSet["run_bash"] || revOpenToolSet["run_control_cli"] {
		t.Fatalf("expected reviewer-open to see only read-only tools, got %v", revOpenToolSet)
	}

	// 2. Fail-closed tools/call enforcement for unauthorized tools
	if _, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "run_bash",
		Arguments: map[string]any{"work_dir": "github.com/org/repo-a", "script": "echo hi"},
	}); err == nil {
		t.Fatal("expected reader-a CallTool(run_bash) to be rejected")
	}
	if _, err := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "devcontainer_control",
		Arguments: map[string]any{"work_dir": "github.com/org/repo-b", "action": "status"},
	}); err == nil {
		t.Fatal("expected dev-b CallTool(devcontainer_control) to be rejected by denied_tools")
	}

	// 3. Per-client allowed_projects filtering in list_workspaces & enforcement in read_file/run_bash
	wsRes, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{Name: "list_workspaces"})
	if err != nil || wsRes.IsError {
		t.Fatalf("reader list_workspaces failed: err=%v res=%+v", err, wsRes)
	}
	wsText := wsRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(wsText, "github.com/org/repo-a") || strings.Contains(wsText, "github.com/org/repo-b") {
		t.Fatalf("expected reader-a list_workspaces to contain only repo-a, got: %s", wsText)
	}

	// reader-a can read repo-a README, denied on repo-b README
	okRead, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "github.com/org/repo-a/README.md"},
	})
	if err != nil || okRead.IsError {
		t.Fatalf("expected reader-a to read repo-a/README.md: err=%v res=%+v", err, okRead)
	}
	deniedRead, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "github.com/org/repo-b/README.md"},
	})
	if err == nil && (deniedRead == nil || !deniedRead.IsError) {
		t.Fatalf("expected reader-a to be denied reading repo-b/README.md, got res=%+v", deniedRead)
	}

	// dev-b can start_bg in repo-b, and reader-a cannot see or poll dev-b's task
	bgRes, err := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "start_bg",
		Arguments: map[string]any{"work_dir": "github.com/org/repo-b", "command": "echo bg-from-b"},
	})
	if err != nil || bgRes.IsError {
		t.Fatalf("expected dev-b start_bg on repo-b to succeed: err=%v res=%+v", err, bgRes)
	}
	var bgPayload map[string]any
	if err := json.Unmarshal([]byte(bgRes.Content[0].(*sdkmcp.TextContent).Text), &bgPayload); err != nil {
		t.Fatalf("unmarshal start_bg: %v", err)
	}
	taskID, _ := bgPayload["id"].(string)
	if taskID == "" {
		t.Fatalf("missing task id in start_bg result: %+v", bgPayload)
	}

	// reader-a bg_task(list) must NOT see repo-b task
	readerBG, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "bg_task",
		Arguments: map[string]any{"action": "list"},
	})
	if err != nil || readerBG.IsError {
		t.Fatalf("reader bg_task(list) failed: err=%v res=%+v", err, readerBG)
	}
	if strings.Contains(readerBG.Content[0].(*sdkmcp.TextContent).Text, taskID) {
		t.Fatalf("expected reader-a bg_task(list) to hide repo-b task %q", taskID)
	}

	// reader-a bg_task(wait, wait_timeout_sec=0) on repo-b task must be denied
	pollDenied, err := readerSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "bg_task",
		Arguments: map[string]any{"action": "wait", "id": taskID, "wait_timeout_sec": 0},
	})
	if err == nil && (pollDenied == nil || !pollDenied.IsError) {
		t.Fatalf("expected reader-a bg_task(wait) on repo-b task to be denied, got res=%+v", pollDenied)
	}

	// reviewer-open bg_task(kill) must be denied even though reviewer-open has no project restriction
	killDenied, err := revOpenSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "bg_task",
		Arguments: map[string]any{"action": "kill", "id": taskID},
	})
	if err == nil && (killDenied == nil || !killDenied.IsError) {
		t.Fatalf("expected reviewer-open bg_task(kill) to be denied, got res=%+v", killDenied)
	}

	// dev-b bg_task(wait) on its own repo-b task succeeds
	devWaitRes, err := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "bg_task",
		Arguments: map[string]any{"action": "wait", "id": taskID, "wait_timeout_sec": 5},
	})
	if err != nil || devWaitRes.IsError {
		t.Fatalf("expected dev-b bg_task(wait) on repo-b task to succeed: err=%v res=%+v", err, devWaitRes)
	}
	if !strings.Contains(devWaitRes.Content[0].(*sdkmcp.TextContent).Text, "bg-from-b") {
		t.Fatalf("expected bg-from-b output from bg_task(wait), got: %s", devWaitRes.Content[0].(*sdkmcp.TextContent).Text)
	}

	// dev-b denied running bash in repo-a
	deniedBash, err := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "run_bash",
		Arguments: map[string]any{"work_dir": "github.com/org/repo-a", "script": "echo nope"},
	})
	if err == nil && (deniedBash == nil || !deniedBash.IsError) {
		t.Fatalf("expected dev-b run_bash on repo-a to be denied, got res=%+v", deniedBash)
	}
}

func TestResolveAuthorizerAllowedToolsSharedSpaceWriteGating(t *testing.T) {
	deps := newTestDeps(t, false)
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth.Provider = "builtin"
	deps.Config.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"explicit-without-flag": {
			AllowedTools: []string{"shared_assets"},
		},
		"explicit-with-flag": {
			AllowedTools:          []string{"shared_assets"},
			AllowSharedSpaceWrite: true,
		},
	}
	authz, err := resolveAuthorizer(deps)
	if err != nil {
		t.Fatalf("resolveAuthorizer: %v", err)
	}
	if authz.AllowSharedSpaceWrite("explicit-without-flag") {
		t.Fatal("expected shared-space write denied without allow_shared_space_write")
	}
	if !authz.AllowTool("explicit-without-flag", "shared_assets") {
		t.Fatal("expected ordinary shared_assets entry to remain allowed for action=list")
	}
	if !authz.AllowSharedSpaceWrite("explicit-with-flag") {
		t.Fatal("expected shared-space write allowed with allow_shared_space_write=true")
	}
}

func TestResolveAuthorizerReviewerForgeWorkflowReadOnly(t *testing.T) {
	deps := newTestDeps(t, false)
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth.Provider = "builtin"
	deps.Config.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"reviewer-client": {
			Role:            "reviewer",
			AllowedProjects: []string{"github.com/org/allowed"},
		},
	}
	authz, err := resolveAuthorizer(deps)
	if err != nil {
		t.Fatalf("resolveAuthorizer: %v", err)
	}
	if !authz.AllowTool("reviewer-client", "forge_workflow") {
		t.Fatal("expected reviewer role to be allowed to invoke read-only forge_workflow actions")
	}
	if authz.AuthorizeWrite(security.WithOAuthClientID(context.Background(), "reviewer-client")) {
		t.Fatal("expected reviewer role to remain denied write capability for mutating forge_workflow actions")
	}
	if !authz.AllowProject("reviewer-client", "github.com/org/allowed") {
		t.Fatal("expected reviewer role to access allowed project for forge_workflow list actions")
	}
	if authz.AllowProject("reviewer-client", "github.com/org/forbidden") {
		t.Fatal("expected reviewer role to be denied unauthorized project for forge_workflow list actions")
	}

	// Config validation must also classify forge_workflow as read-only so a developer client
	// can coexist with a custom allowed_tools read-only client that includes forge_workflow.
	t.Setenv("TEST_OAUTH_SIGNING_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("TEST_OAUTH_ADMIN_PASS", "test-admin-password")
	deps.Config.Auth.OAuth.PublicURL = "https://mcp.example.com"
	deps.Config.Auth.OAuth.Builtin.SigningSecretEnv = "TEST_OAUTH_SIGNING_SECRET"
	deps.Config.Auth.OAuth.Builtin.AdminPasswordEnv = "TEST_OAUTH_ADMIN_PASS"
	deps.Config.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
	deps.Config.Auth.OAuth.Builtin.Clients["reviewer-client"] = config.BuiltinOAuthClientConfig{Role: "reviewer"}
	deps.Config.Auth.OAuth.Builtin.Clients["dev-client"] = config.BuiltinOAuthClientConfig{Role: "developer"}
	deps.Config.Auth.OAuth.Builtin.Clients["custom-ro"] = config.BuiltinOAuthClientConfig{AllowedTools: []string{"read_file", "forge_workflow"}}
	if err := deps.Config.Validate(); err != nil {
		t.Fatalf("expected developer + custom read-only client with forge_workflow to pass config.Validate(), got: %v", err)
	}
}

func TestForgeWorkflowRBACOverMCP(t *testing.T) {
	deps := newTestDeps(t, true)
	root := deps.Config.Workspace.Root
	repoA := filepath.Join(root, "github.com", "org", "repo-a")
	repoB := filepath.Join(root, "github.com", "org", "repo-b")
	for _, dir := range []string{repoA, repoB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	fakeBin := t.TempDir()
	ghStub := "#!/bin/sh\nif [ \"$1\" = \"api\" ]; then\n  echo '[{\"number\":1,\"title\":\"v0.5.2\",\"state\":\"open\",\"open_issues\":1,\"closed_issues\":0}]'\n  exit 0\nfi\nif [ \"$1\" = \"issue\" ] && [ \"$2\" = \"list\" ]; then\n  echo '[{\"number\":10,\"title\":\"Test issue\",\"state\":\"OPEN\",\"url\":\"https://github.com/org/repo-a/issues/10\"}]'\n  exit 0\nfi\nexit 1\n"
	if err := os.WriteFile(filepath.Join(fakeBin, "gh"), []byte(ghStub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:        "builtin",
		PublicURL:       "https://mcp.example.com",
		ScopesSupported: []string{"mcp"},
		Builtin: config.BuiltinOAuthConfig{
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"reviewer-a": {
					Role:            "reviewer",
					AllowedProjects: []string{"github.com/org/repo-a"},
				},
			},
		},
	}

	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	st, ct := sdkmcp.NewInMemoryTransports()
	ctx := security.WithOAuthClientID(context.Background(), "reviewer-a")
	srvSess, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("srv.Connect: %v", err)
	}
	t.Cleanup(func() { _ = srvSess.Close() })
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "rev-client", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("cli.Connect: %v", err)
	}
	t.Cleanup(func() { _ = cliSess.Close() })

	// 1. Read-only list_milestones and list_issues succeed on allowed project repo-a.
	msRes, err := cliSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "forge_workflow",
		Arguments: map[string]any{"action": "list_milestones", "work_dir": "github.com/org/repo-a"},
	})
	if err != nil || msRes.IsError || !strings.Contains(msRes.Content[0].(*sdkmcp.TextContent).Text, "v0.5.2") {
		t.Fatalf("expected reviewer-a list_milestones on repo-a to succeed, err=%v res=%+v", err, msRes)
	}
	issRes, err := cliSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "forge_workflow",
		Arguments: map[string]any{"action": "list_issues", "work_dir": "github.com/org/repo-a"},
	})
	if err != nil || issRes.IsError || !strings.Contains(issRes.Content[0].(*sdkmcp.TextContent).Text, "Test issue") {
		t.Fatalf("expected reviewer-a list_issues on repo-a to succeed, err=%v res=%+v", err, issRes)
	}

	// 2. Read-only list_issues on disallowed project repo-b is denied.
	deniedProj, err := cliSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "forge_workflow",
		Arguments: map[string]any{"action": "list_issues", "work_dir": "github.com/org/repo-b"},
	})
	if err == nil && (deniedProj == nil || !deniedProj.IsError) {
		t.Fatalf("expected reviewer-a list_issues on repo-b to be denied, got res=%+v", deniedProj)
	}

	// 3. Mutating forge_workflow actions are denied for reviewer role.
	for _, act := range []string{"create_milestone", "create_issue", "check_item", "create_release"} {
		deniedWrite, callErr := cliSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
			Name:      "forge_workflow",
			Arguments: map[string]any{"action": act, "work_dir": "github.com/org/repo-a"},
		})
		if callErr == nil && (deniedWrite == nil || !deniedWrite.IsError) {
			t.Fatalf("expected reviewer-a forge_workflow(action=%s) to be denied, got res=%+v", act, deniedWrite)
		}
	}
}

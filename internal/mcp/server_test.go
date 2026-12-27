package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestMain(m *testing.M) {
	if security.MaybeRunLandlockHelper() {
		return
	}
	os.Exit(m.Run())
}

func newTestDeps(t *testing.T, localDevBypass bool) Dependencies {
	t.Helper()
	root := t.TempDir()
	proj := filepath.Join(root, "github.com", "org", "sample")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "hello.txt"), []byte("hello from workspace-mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Auth.LocalDevBypass = localDevBypass
	if !localDevBypass {
		cfg.Auth.PublicOrigin = "https://mcp.example.com"
		cfg.Auth.Mode = "cloudflare_access"
		cfg.Auth.CloudflareAccess.TeamDomain = "https://example.cloudflareaccess.com"
		cfg.Auth.CloudflareAccess.Audience = "test-aud"
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := security.NewCFJWTVerifier(security.AuthOptions{
		LocalDevBypass: localDevBypass,
		TeamDomain:     cfg.Auth.CloudflareAccess.TeamDomain,
		Audience:       cfg.Auth.CloudflareAccess.Audience,
	})
	if err != nil {
		t.Fatal(err)
	}
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	tasks := task.NewManager(guard, router, output, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	t.Cleanup(tasks.Shutdown)

	return Dependencies{
		Version:   "test",
		Config:    cfg,
		Auth:      verifier,
		Workspace: workspace.NewService(guard),
		Tasks:     tasks,
	}
}

func TestHTTPHandlerHealthAndAuthEnforcement(t *testing.T) {
	deps := newTestDeps(t, false)
	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	resp, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", resp.StatusCode)
	}

	mcpResp, err := ts.Client().Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /mcp, got %d", mcpResp.StatusCode)
	}
}

func TestStreamableHTTPEndToEndTools(t *testing.T) {
	deps := newTestDeps(t, true)
	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(toolsRes.Tools) != 14 {
		t.Fatalf("expected 14 base tools, got %d", len(toolsRes.Tools))
	}

	wsRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "list_workspaces",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool list_workspaces: %v", err)
	}
	if len(wsRes.Content) == 0 {
		t.Fatal("expected non-empty content from list_workspaces")
	}
	textContent, ok := wsRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(textContent.Text, "github.com/org/sample") {
		t.Fatalf("unexpected list_workspaces output: %#v", wsRes.Content[0])
	}

	bashRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "run_bash",
		Arguments: map[string]any{
			"work_dir": "github.com/org/sample",
			"script":   "cat hello.txt",
		},
	})
	if err != nil {
		t.Fatalf("CallTool run_bash: %v", err)
	}
	bashText, ok := bashRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(bashText.Text, "hello from workspace-mcp") {
		t.Fatalf("unexpected run_bash output: %#v", bashRes.Content[0])
	}

	if _, err := exec.LookPath("git"); err == nil {
		cliRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: "git_workflow",
			Arguments: map[string]any{
				"work_dir": "github.com/org/sample",
				"action":   "rebase",
			},
		})
		if err == nil && (cliRes == nil || !cliRes.IsError) {
			t.Fatalf("expected git_workflow(action=rebase) to be rejected, got: %#v", cliRes)
		}
	}

	dcRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "devcontainer_control",
		Arguments: map[string]any{
			"work_dir": "github.com/org/sample",
			"action":   "status",
		},
	})
	if err != nil {
		t.Fatalf("CallTool devcontainer_control: %v", err)
	}
	dcText, ok := dcRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(dcText.Text, `"has_config":false`) {
		t.Fatalf("unexpected devcontainer_control output: %#v", dcRes.Content[0])
	}

	// Verify dot-free workspace alias works end-to-end with list_dir and run_bash
	alias := security.WorkspaceAlias("github.com/org/sample")
	if !strings.Contains(textContent.Text, alias) {
		t.Fatalf("expected list_workspaces to include alias %q, got %s", alias, textContent.Text)
	}
	listDirRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "list_dir",
		Arguments: map[string]any{
			"dir": alias,
		},
	})
	if err != nil {
		t.Fatalf("CallTool list_dir via alias: %v", err)
	}
	ldText, ok := listDirRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(ldText.Text, "hello.txt") {
		t.Fatalf("unexpected list_dir output: %#v", listDirRes.Content[0])
	}

	aliasBashRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "run_bash",
		Arguments: map[string]any{
			"project":  alias,
			"work_dir": alias,
			"script":   "cat hello.txt",
		},
	})
	if err != nil {
		t.Fatalf("CallTool run_bash via alias: %v", err)
	}
	abText, ok := aliasBashRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(abText.Text, "hello from workspace-mcp") {
		t.Fatalf("unexpected run_bash via alias output: %#v", aliasBashRes.Content[0])
	}

	// git_workflow(action=clone) (structured URL-free params) must reject existing directory cleanly
	cloneRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "git_workflow",
		Arguments: map[string]any{
			"action":   "clone",
			"provider": "github",
			"owner":    "org",
			"repo":     "sample",
		},
	})
	if err == nil && (cloneRes == nil || !cloneRes.IsError) {
		t.Fatalf("expected git_workflow(action=clone) to reject existing directory, got err=%v res=%+v", err, cloneRes)
	}
}

func TestAllowedHostsTunnelHostHeaderAndOAuthProtectedResourceMetadata(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:        "external",
		PublicURL:       "https://mcp.example.com",
		Issuer:          "https://accounts.google.com",
		Audience:        "test-client-id",
		AllowedEmails:   []string{"owner@example.com"},
		ScopesSupported: []string{"openid", "email"},
	}

	oauthVerifier, err := security.NewOAuthVerifier(security.OAuthOptions{
		LocalDevBypass: true, // bypass signature in this routing/metadata test
		PublicURL:      deps.Config.Auth.OAuth.PublicURL,
		Issuer:         deps.Config.Auth.OAuth.Issuer,
		Audience:       deps.Config.Auth.OAuth.Audience,
		AllowedEmails:  deps.Config.Auth.OAuth.AllowedEmails,
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}
	deps.Auth = oauthVerifier

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. RFC 9728 metadata endpoints must be served unauthenticated for allowed Host
	for _, metaPath := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		req := httptest.NewRequest(http.MethodGet, metaPath, nil)
		req.Host = "mcp.example.com"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", metaPath, rec.Code)
		}
		var meta oauthProtectedResourceMetadata
		if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
			t.Fatalf("decode metadata on %s: %v", metaPath, err)
		}
		if meta.Resource != "https://mcp.example.com/mcp" || len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != "https://accounts.google.com" {
			t.Fatalf("unexpected RFC 9728 metadata on %s: %+v", metaPath, meta)
		}
	}

	// 2. Evil Host header must be rejected with 403 across MCP, healthz, and metadata endpoints
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/mcp"},
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/.well-known/oauth-protected-resource"},
	} {
		evilReq := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		evilReq.Host = "evil.example.com"
		evilRec := httptest.NewRecorder()
		handler.ServeHTTP(evilRec, evilReq)
		if evilRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed Host header on %s %s, got %d", tc.method, tc.path, evilRec.Code)
		}
	}

	// 3. Allowed Tunnel Host header must pass Host check and reach MCP handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = "mcp.example.com"
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "tunnel-test-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("expected MCP handshake to succeed with allowed Host header, got: %v", err)
	}
	_ = session.Close()
}

func TestGitWorkflowStatusRejectsBackground(t *testing.T) {
	deps := newTestDeps(t, true)
	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "git-bg-status-test", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = session.Close() }()

	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "git_workflow",
		Arguments: map[string]any{
			"action":     "status",
			"work_dir":   "github.com/org/sample",
			"background": true,
		},
	})
	if err != nil {
		t.Fatalf("expected tool-level error result, got transport error: %v", err)
	}
	if res == nil || !res.IsError || len(res.Content) == 0 {
		t.Fatalf("expected git_workflow(action=status, background=true) to return tool error, got res=%+v", res)
	}
	tc, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent in error result, got %T", res.Content[0])
	}
	if !strings.Contains(tc.Text, "background=true is only supported for clone, fetch, pull, and push") {
		t.Fatalf("unexpected error text for status+background: %s", tc.Text)
	}
}

func TestGitWorkflowBackgroundFetchForwarding(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available in PATH")
	}
	deps := newTestDeps(t, true)
	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "org", "sample")
	if out, err := exec.Command("git", "init", "-q", "-b", "main", repoDir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "remote", "add", "origin", "https://github.com/org/sample.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	fakeFetchScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"config\" ]; then exec %q \"$@\"; fi\necho \"MCP_BG_FETCH:$*\"\nexit 0\n", realGit)
	if err := os.WriteFile(fakeGit, []byte(fakeFetchScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "git-bg-fetch-test", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = session.Close() }()

	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "git_workflow",
		Arguments: map[string]any{
			"action":     "fetch",
			"work_dir":   "github.com/org/sample",
			"background": true,
		},
	})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("expected MCP git_workflow(action=fetch, background=true) to succeed, err=%v res=%+v", err, res)
	}
	var payload struct {
		TaskID      string `json:"task_id"`
		Background  bool   `json:"background"`
		Status      string `json:"status"`
		RuntimeMode string `json:"runtime_mode"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
		t.Fatalf("unmarshal git_workflow result: %v", err)
	}
	if !payload.Background || !strings.HasPrefix(payload.TaskID, "git-") || payload.Status != "running" || payload.RuntimeMode != string(runtime.ModeDirect) {
		t.Fatalf("unexpected MCP background fetch payload: %+v", payload)
	}

	waitRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "bg_task",
		Arguments: map[string]any{
			"action": "wait",
			"id":     payload.TaskID,
		},
	})
	if err != nil || waitRes == nil || waitRes.IsError || !strings.Contains(waitRes.Content[0].(*sdkmcp.TextContent).Text, "MCP_BG_FETCH:") {
		t.Fatalf("expected bg_task(wait) on MCP git fetch task to succeed, err=%v res=%+v", err, waitRes)
	}
}

func TestGitWorkflowBackgroundPushForwarding(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available in PATH")
	}
	deps := newTestDeps(t, true)
	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "org", "sample")
	if out, err := exec.Command("git", "init", "-q", "-b", "main", repoDir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "remote", "add", "origin", "https://github.com/org/sample.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	fakePushScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"config\" ]; then exec %q \"$@\"; fi\necho \"MCP_BG_PUSH:$*\"\nexit 0\n", realGit)
	if err := os.WriteFile(fakeGit, []byte(fakePushScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "git-bg-push-test", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = session.Close() }()

	// --force must remain rejected even when background=true.
	forceRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "git_workflow",
		Arguments: map[string]any{
			"action":     "push",
			"work_dir":   "github.com/org/sample",
			"force":      true,
			"background": true,
		},
	})
	if err != nil || forceRes == nil || !forceRes.IsError || !strings.Contains(forceRes.Content[0].(*sdkmcp.TextContent).Text, "--force is permanently unsupported") {
		t.Fatalf("expected MCP git_workflow(action=push, force=true, background=true) to fail closed, err=%v res=%+v", err, forceRes)
	}

	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "git_workflow",
		Arguments: map[string]any{
			"action":       "push",
			"work_dir":     "github.com/org/sample",
			"set_upstream": true,
			"branch":       "main",
			"background":   true,
		},
	})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("expected MCP git_workflow(action=push, background=true) to succeed, err=%v res=%+v", err, res)
	}
	var payload struct {
		TaskID      string `json:"task_id"`
		Background  bool   `json:"background"`
		Status      string `json:"status"`
		RuntimeMode string `json:"runtime_mode"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
		t.Fatalf("unmarshal git_workflow result: %v", err)
	}
	if !payload.Background || !strings.HasPrefix(payload.TaskID, "git-") || payload.Status != "running" || payload.RuntimeMode != string(runtime.ModeDirect) {
		t.Fatalf("unexpected MCP background push payload: %+v", payload)
	}

	waitRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "bg_task",
		Arguments: map[string]any{
			"action": "wait",
			"id":     payload.TaskID,
		},
	})
	if err != nil || waitRes == nil || waitRes.IsError || !strings.Contains(waitRes.Content[0].(*sdkmcp.TextContent).Text, "MCP_BG_PUSH:") || !strings.Contains(waitRes.Content[0].(*sdkmcp.TextContent).Text, "push -u origin main") {
		t.Fatalf("expected bg_task(wait) on MCP git push task to succeed, err=%v res=%+v", err, waitRes)
	}
}

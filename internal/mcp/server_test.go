package mcp

import (
	"context"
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
		cfg.Auth.CloudflareAccess.TeamDomain = "https://example.cloudflareaccess.com"
		cfg.Auth.CloudflareAccess.Audience = "test-aud"
	}

	guard, err := security.NewPathGuard(root, nil)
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
	handler, err := NewHTTPHandler(deps)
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
	handler, err := NewHTTPHandler(deps)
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
	if len(toolsRes.Tools) < 14 {
		t.Fatalf("expected at least 14 tools, got %d", len(toolsRes.Tools))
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
			Name: "run_control_cli",
			Arguments: map[string]any{
				"work_dir": "github.com/org/sample",
				"cli":      "git",
				"args":     []string{"--version"},
			},
		})
		if err != nil {
			t.Fatalf("CallTool run_control_cli: %v", err)
		}
		cliText, ok := cliRes.Content[0].(*sdkmcp.TextContent)
		if !ok || !strings.Contains(cliText.Text, "git version") {
			t.Fatalf("unexpected run_control_cli output: %#v", cliRes.Content[0])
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

	// clone_repo must reject existing directory cleanly
	cloneRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "clone_repo",
		Arguments: map[string]any{
			"url": "https://github.com/org/sample.git",
		},
	})
	if err == nil && (cloneRes == nil || !cloneRes.IsError) {
		t.Fatalf("expected clone_repo to reject existing directory, got err=%v res=%+v", err, cloneRes)
	}
}

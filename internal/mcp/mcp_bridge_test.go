package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func newMockDownstreamMCP(t *testing.T, tools []*sdkmcp.Tool, handler sdkmcp.ToolHandler) *httptest.Server {
	t.Helper()
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "mock-downstream", Version: "1.0.0"}, nil)
	for _, tool := range tools {
		srv.AddTool(tool, handler)
	}
	httpHandler := sdkmcp.NewStreamableHTTPHandler(func(*http.Request) *sdkmcp.Server {
		return srv
	}, &sdkmcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(httpHandler)
	t.Cleanup(ts.Close)
	return ts
}

func newTestDepsBase(t *testing.T, cfg *config.Config, maxSync int) Dependencies {
	t.Helper()
	root := t.TempDir()
	cfg.Workspace.Root = root
	cfg.Server.ListenAddr = "127.0.0.1:8080"
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 4096, nil), task.Limits{
		MaxSyncTasks: maxSync,
	})
	t.Cleanup(taskMgr.Shutdown)
	verifier, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	return wireTestPlan(t, Dependencies{
		Version:   "v0.6.0-test",
		Config:    cfg,
		Auth:      verifier,
		Workspace: workspace.NewService(guard),
		Tasks:     taskMgr,
	})
}

func TestMCPBridgeEndToEndDiscoveryInvokeAndShutdown(t *testing.T) {
	echoSchema := json.RawMessage(`{"type":"object","properties":{"msg":{"type":"string"}},"required":["msg"]}`)
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "inspect_scene",
			Description: "Inspect current scene",
			InputSchema: echoSchema,
		},
		{
			Name:        "render_frame",
			Description: "Render a frame",
			InputSchema: echoSchema,
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
		},
	}, func(_ context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var in map[string]any
		_ = json.Unmarshal(req.Params.Arguments, &in)
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{
				&sdkmcp.TextContent{Text: req.Params.Name + ":" + in["msg"].(string)},
			},
		}, nil
	})

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:              "blender",
			URL:               downstream.URL,
			ToolPrefix:        "bl",
			Required:          true,
			ReadOnlyTools:     []string{"inspect_scene"},
			TrustReadOnlyHint: false,
			Timeout:           config.Duration{Duration: 5 * time.Second},
			MaxConcurrent:     2,
		},
	}

	deps := newTestDepsBase(t, cfg, 4)
	if _, err := NewHTTPHandler(deps); err == nil {
		t.Fatal("expected NewHTTPHandler to reject enabled mcp_servers")
	}

	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	rec := postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
		"params":  map[string]any{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list HTTP %d: %s", rec.Code, rec.Body.String())
	}
	resp := parseMCPResultJSON(t, rec.Body.Bytes())
	toolsRaw := resp["result"].(map[string]any)["tools"].([]any)
	found := map[string]map[string]any{}
	for _, item := range toolsRaw {
		tm := item.(map[string]any)
		found[tm["name"].(string)] = tm
	}
	inspectTool, ok := found["bl_inspect_scene"]
	if !ok {
		t.Fatalf("expected bl_inspect_scene in tools/list, got %v", found)
	}
	if ann, _ := inspectTool["annotations"].(map[string]any); ann == nil || ann["readOnlyHint"] != true {
		t.Fatalf("expected bl_inspect_scene readOnlyHint=true, got %v", inspectTool["annotations"])
	}
	renderTool, ok := found["bl_render_frame"]
	if !ok {
		t.Fatalf("expected bl_render_frame in tools/list")
	}
	// TrustReadOnlyHint is false, so downstream ReadOnlyHint=true MUST be stripped to false.
	if ann, _ := renderTool["annotations"].(map[string]any); ann != nil && ann["readOnlyHint"] == true {
		t.Fatalf("expected bl_render_frame readOnlyHint=false when trust_readonly_hint=false, got %v", ann)
	}

	callRec := postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "bl_inspect_scene",
			"arguments": map[string]any{"msg": "cube"},
		},
	})
	if callRec.Code != http.StatusOK {
		t.Fatalf("tools/call HTTP %d: %s", callRec.Code, callRec.Body.String())
	}
	callResp := parseMCPResultJSON(t, callRec.Body.Bytes())
	content := callResp["result"].(map[string]any)["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	if text != "inspect_scene:cube" {
		t.Fatalf("unexpected tool output %q", text)
	}

	// Graceful shutdown rejects subsequent calls with server_shutting_down.
	rt.StopAccepting()
	rt.CancelActive()
	afterRec := postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "bl_inspect_scene",
			"arguments": map[string]any{"msg": "cube"},
		},
	})
	if afterRec.Code != http.StatusOK {
		t.Fatalf("post-shutdown tools/call HTTP %d: %s", afterRec.Code, afterRec.Body.String())
	}
	afterResp := parseMCPResultJSON(t, afterRec.Body.Bytes())
	afterRes := afterResp["result"].(map[string]any)
	if afterRes["isError"] != true {
		t.Fatalf("expected isError=true after StopAccepting, got %v", afterRes)
	}
	afterText := afterRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(afterText, string(errcode.ServerShuttingDown)) {
		t.Fatalf("expected %s after StopAccepting, got %q", errcode.ServerShuttingDown, afterText)
	}
	if err := rt.Close(context.Background()); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
}

func TestMCPBridgeOptionalServerCollisionFailFast(t *testing.T) {
	srvA := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{Name: "b_c", Description: "A tool", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{}, nil
	})
	srvB := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{Name: "c", Description: "B tool", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{}, nil
	})

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{Name: "srv_a", URL: srvA.URL, ToolPrefix: "a", Required: false, Timeout: config.Duration{Duration: 5 * time.Second}, MaxConcurrent: 1},
		{Name: "srv_b", URL: srvB.URL, ToolPrefix: "a_b", Required: false, Timeout: config.Duration{Duration: 5 * time.Second}, MaxConcurrent: 1},
	}

	deps := newTestDepsBase(t, cfg, 2)
	if _, err := NewHTTPRuntime(deps); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected cross-server collision fail-fast even with required=false, got: %v", err)
	}
}

func TestMCPBridgeDualWriterDynamicRBACRejected(t *testing.T) {
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{Name: "mutate", Description: "Write tool", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{}, nil
	})

	c1 := config.DefaultClientConfig()
	c1.AllowedTools = config.AllowlistFromSlice([]string{"list_workspaces"})
	c1.SideloadAllowedTools = config.AllowlistFromSlice([]string{"dyn_mutate"})

	c2 := config.DefaultClientConfig()
	c2.AllowedTools = config.AllowlistFromSlice([]string{"list_workspaces"})
	c2.SideloadAllowedTools = config.AllowlistFromSlice([]string{"dyn_mutate"})

	cfg := config.Default()
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/callback"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": c1, "c2": c2}
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{Name: "dyn", URL: downstream.URL, ToolPrefix: "dyn", Required: true, Timeout: config.Duration{Duration: 5 * time.Second}, MaxConcurrent: 1},
	}

	deps := newTestDepsBase(t, cfg, 2)
	if _, err := NewHTTPRuntime(deps); err == nil || !strings.Contains(err.Error(), "at most one write-capable client") {
		t.Fatalf("expected single-writer invariant rejection for two dynamic writers, got: %v", err)
	}
}

func TestMCPBridgeCollisionFailFast(t *testing.T) {
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "file",
			Description: "Collides with built-in read_file",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{}, nil
	})

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:          "read_srv",
			URL:           downstream.URL,
			ToolPrefix:    "read",
			Required:      true,
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 1,
		},
	}

	deps := newTestDepsBase(t, cfg, 2)
	if _, err := NewHTTPRuntime(deps); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected collision error for read_file, got: %v", err)
	}
}

func TestMCPBridgeMultiClientRBACAndReadOnlyHint(t *testing.T) {
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "get_status",
			Description: "Read status",
			InputSchema: json.RawMessage(`{"type":"object"}`),
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
		},
		{
			Name:        "mutate_state",
			Description: "Mutate state",
			InputSchema: json.RawMessage(`{"type":"object"}`),
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: false},
		},
	}, func(_ context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: req.Params.Name}},
		}, nil
	})

	reviewerCfg := config.DefaultClientConfig()
	reviewerCfg.Role = security.RoleReviewer
	reviewerCfg.SideloadAllowedTools = config.AllowlistFromSlice([]string{"comfy_get_status", "comfy_mutate_state"})

	devCfg := config.DefaultClientConfig()
	devCfg.Role = security.RoleDeveloper
	devCfg.SideloadAllowedTools = config.AllowlistFromSlice([]string{"comfy_get_status", "comfy_mutate_state"})

	cfg := config.Default()
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/callback"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"rev": reviewerCfg,
		"dev": devCfg,
	}
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:              "comfy",
			URL:               downstream.URL,
			ToolPrefix:        "comfy",
			Required:          true,
			TrustReadOnlyHint: true,
			Timeout:           config.Duration{Duration: 5 * time.Second},
			MaxConcurrent:     2,
		},
	}

	deps := newTestDepsBase(t, cfg, 4)
	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	revCtx := security.WithOAuthClientID(context.Background(), "rev")
	devCtx := security.WithOAuthClientID(context.Background(), "dev")

	// Reviewer can read trusted read-only tool, MUST be denied write tool (both AuthorizeTool and AuthorizeSideloadWrite).
	if !deps.Authorizer.AuthorizeTool(revCtx, "comfy_get_status") {
		t.Fatal("reviewer should be allowed trusted read-only tool comfy_get_status")
	}
	if deps.Authorizer.AuthorizeTool(revCtx, "comfy_mutate_state") {
		t.Fatal("reviewer MUST be denied write tool comfy_mutate_state")
	}
	if deps.Authorizer.AuthorizeSideloadWrite(revCtx, "comfy_mutate_state") {
		t.Fatal("reviewer MUST be denied AuthorizeSideloadWrite(comfy_mutate_state)")
	}

	// Developer can call both.
	if !deps.Authorizer.AuthorizeTool(devCtx, "comfy_get_status") {
		t.Fatal("dev should be allowed comfy_get_status")
	}
	if !deps.Authorizer.AuthorizeSideloadWrite(devCtx, "comfy_mutate_state") {
		t.Fatal("dev should be allowed AuthorizeSideloadWrite(comfy_mutate_state)")
	}

	// Client without explicit sideload_allowed_tools cannot invoke proxied tool (fail-closed).
	unknownCtx := security.WithOAuthClientID(context.Background(), "other")
	if deps.Authorizer.AuthorizeTool(unknownCtx, "comfy_get_status") {
		t.Fatal("unknown client MUST be denied comfy_get_status")
	}
}

func TestMCPBridgeSyncBudgetExhaustion(t *testing.T) {
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "ping",
			Description: "Ping",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "pong"}},
		}, nil
	})

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:          "svc",
			URL:           downstream.URL,
			ToolPrefix:    "svc",
			Required:      true,
			ReadOnlyTools: []string{"ping"},
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 2,
		},
	}

	deps := newTestDepsBase(t, cfg, 1)
	release, err := deps.Tasks.TryAcquireSyncSlot()
	if err != nil {
		t.Fatalf("pre-acquire sync slot: %v", err)
	}
	defer release()

	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	rec := postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "svc_ping",
			"arguments": map[string]any{},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call HTTP %d: %s", rec.Code, rec.Body.String())
	}
	resp := parseMCPResultJSON(t, rec.Body.Bytes())
	res := resp["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("expected isError=true on exhausted sync slot, got %v", res)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, string(errcode.QueueFull)) {
		t.Fatalf("expected %s in error payload, got %q", errcode.QueueFull, text)
	}
}

func TestMCPBridgePerServerConcurrencyQueueFull(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{Name: "slow", Description: "Blocks until released", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "done"}}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:          "sat",
			URL:           downstream.URL,
			ToolPrefix:    "sat",
			Required:      true,
			ReadOnlyTools: []string{"slow"},
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 1,
		},
	}

	deps := newTestDepsBase(t, cfg, 4)
	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	defer func() {
		close(release)
		_ = rt.Close(context.Background())
	}()

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		firstDone <- postMCPJSONRPC(t, rt.Handler, map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": "sat_slow", "arguments": map[string]any{}},
		})
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first call did not reach downstream in time")
	}

	secondRec := postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "sat_slow", "arguments": map[string]any{}},
	})
	if secondRec.Code != http.StatusOK {
		t.Fatalf("second call HTTP %d: %s", secondRec.Code, secondRec.Body.String())
	}
	secondResp := parseMCPResultJSON(t, secondRec.Body.Bytes())
	secondRes := secondResp["result"].(map[string]any)
	if secondRes["isError"] != true {
		t.Fatalf("expected isError=true for saturated per-server sem, got %v", secondRes)
	}
	secondText := secondRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(secondText, string(errcode.QueueFull)) {
		t.Fatalf("expected %s for saturated per-server sem, got %q", errcode.QueueFull, secondText)
	}
}

package mcp

import (
	"bytes"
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
)

func postMCPJSONRPC(t *testing.T, handler http.Handler, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal jsonrpc: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", bytes.NewReader(raw))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func parseMCPResultJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	trimmed := bytes.TrimSpace(raw)
	// Handle both plain application/json and SSE "data: {...}" responses.
	if bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:")) {
		for _, line := range strings.Split(string(trimmed), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "data:") {
				trimmed = []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
				break
			}
		}
	}
	var out map[string]any
	if err := json.Unmarshal(trimmed, &out); err != nil {
		t.Fatalf("unmarshal MCP response %q: %v", string(raw), err)
	}
	return out
}

func TestCustomAPIToolsEndToEndRegistrationInvokeAndErrors(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/items/7":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"7","status":"ok"}`))
		case "/v1/missing":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	root := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 4096, nil), task.Limits{
		MaxSyncTasks: 4,
	})
	t.Cleanup(taskMgr.Shutdown)

	disabled := false
	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Auth.LocalDevBypass = true
	cfg.Server.ListenAddr = "127.0.0.1:8080"
	cfg.Sideload.CustomAPITools = []config.CustomAPIToolConfig{
		{
			ToolName:         "inventory_api",
			URL:              upstream.URL + "/v1",
			Description:      "Inventory lookup",
			Timeout:          config.Duration{Duration: 5 * time.Second},
			MaxRequestBytes:  1024,
			MaxResponseBytes: 4096,
			MaxConcurrent:    2,
			Endpoints: []config.CustomAPIEndpointConfig{
				{
					Name:       "get_item",
					Path:       "/items/{id}",
					Method:     "GET",
					PathSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","pattern":"^[0-9]+$"}},"required":["id"]}`),
				},
				{
					Name:   "missing",
					Path:   "/missing",
					Method: "GET",
				},
			},
		},
		{
			ToolName:         "disabled_custom_api",
			Enabled:          &disabled,
			URL:              upstream.URL,
			Timeout:          config.Duration{Duration: 5 * time.Second},
			MaxRequestBytes:  1024,
			MaxResponseBytes: 4096,
			MaxConcurrent:    2,
			Endpoints: []config.CustomAPIEndpointConfig{
				{Name: "ping", Path: "/ping", Method: "GET"},
			},
		},
	}

	verifier, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}

	deps := wireTestPlan(t, Dependencies{
		Version:   "v0.6.0-test",
		Config:    cfg,
		Auth:      verifier,
		Workspace: workspace.NewService(guard),
		Tasks:     taskMgr,
	})

	// NewHTTPHandler must fail closed when enabled custom_api_tools exist.
	if _, err := NewHTTPHandler(deps); err == nil {
		t.Fatalf("expected NewHTTPHandler to reject enabled custom_api_tools")
	}

	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	// 1. tools/list includes inventory_api (ReadOnlyHint=true) and excludes disabled_custom_api.
	rec := postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
		"params":  map[string]any{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list HTTP %d: %s", rec.Code, rec.Body.String())
	}
	listResp := parseMCPResultJSON(t, rec.Body.Bytes())
	resultObj := listResp["result"].(map[string]any)
	tools := resultObj["tools"].([]any)
	foundInventory := false
	for _, item := range tools {
		tm := item.(map[string]any)
		if tm["name"] == "disabled_custom_api" {
			t.Fatalf("disabled custom API tool must not appear in tools/list")
		}
		if tm["name"] == "inventory_api" {
			foundInventory = true
			ann, _ := tm["annotations"].(map[string]any)
			if ann == nil || ann["readOnlyHint"] != true {
				t.Fatalf("expected inventory_api to have readOnlyHint=true, got %#v", ann)
			}
		}
	}
	if !foundInventory {
		t.Fatalf("expected inventory_api in tools/list")
	}

	// 2. tools/call succeeds against httptest upstream.
	rec = postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "inventory_api",
			"arguments": map[string]any{
				"endpoint":    "get_item",
				"path_params": map[string]string{"id": "7"},
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call HTTP %d: %s", rec.Code, rec.Body.String())
	}
	callResp := parseMCPResultJSON(t, rec.Body.Bytes())
	callRes := callResp["result"].(map[string]any)
	if isErr, _ := callRes["isError"].(bool); isErr {
		t.Fatalf("expected successful tool call, got error: %#v", callRes)
	}
	contentArr := callRes["content"].([]any)
	textPayload := contentArr[0].(map[string]any)["text"].(string)
	var outPayload map[string]any
	if err := json.Unmarshal([]byte(textPayload), &outPayload); err != nil {
		t.Fatalf("unmarshal tool output: %v", err)
	}
	if int(outPayload["status_code"].(float64)) != 200 || outPayload["encoding"] != "json" {
		t.Fatalf("unexpected tool output payload: %#v", outPayload)
	}

	// 3. Schema failure returns CallToolResult{isError: true} with canonical errcode JSON.
	rec = postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "inventory_api",
			"arguments": map[string]any{
				"endpoint":    "get_item",
				"path_params": map[string]string{"id": "not-digits"},
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("schema error call HTTP %d: %s", rec.Code, rec.Body.String())
	}
	errResp := parseMCPResultJSON(t, rec.Body.Bytes())
	errRes := errResp["result"].(map[string]any)
	if isErr, _ := errRes["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true for schema violation, got %#v", errRes)
	}
	errText := errRes["content"].([]any)[0].(map[string]any)["text"].(string)
	var ecPayload map[string]string
	if err := json.Unmarshal([]byte(errText), &ecPayload); err != nil {
		t.Fatalf("expected canonical errcode JSON, got %q: %v", errText, err)
	}
	if ecPayload["error_code"] != string(errcode.InvalidParams) {
		t.Fatalf("expected error_code=%q, got %#v", errcode.InvalidParams, ecPayload)
	}

	// 4. StopAccepting causes subsequent calls to return isError=true with server_shutting_down.
	rt.StopAccepting()
	rec = postMCPJSONRPC(t, rt.Handler, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "inventory_api",
			"arguments": map[string]any{
				"endpoint": "missing",
			},
		},
	})
	sdResp := parseMCPResultJSON(t, rec.Body.Bytes())
	sdRes := sdResp["result"].(map[string]any)
	if isErr, _ := sdRes["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true after StopAccepting, got %#v", sdRes)
	}
	sdText := sdRes["content"].([]any)[0].(map[string]any)["text"].(string)
	var sdPayload map[string]string
	if err := json.Unmarshal([]byte(sdText), &sdPayload); err != nil {
		t.Fatalf("unmarshal shutdown errcode JSON: %v", err)
	}
	if sdPayload["error_code"] != string(errcode.ServerShuttingDown) {
		t.Fatalf("expected error_code=%q, got %#v", errcode.ServerShuttingDown, sdPayload)
	}
}

func TestCustomAPIToolsRBACReadOnlyAndWriteIsolation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	root := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 4096, nil), task.Limits{
		MaxSyncTasks: 4,
	})
	t.Cleanup(taskMgr.Shutdown)

	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.PublicOrigin = "https://mcp.example.com"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/callback"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"ro-client": {
			Role:                 "reviewer",
			AllowedTools:         config.UnrestrictedAllowlist(),
			SideloadAllowedTools: config.AllowlistFromSlice([]string{"ro_api"}),
			AllowedProjects:      config.UnrestrictedAllowlist(),
		},
		"dev-client": {
			Role:                 "developer",
			AllowedTools:         config.UnrestrictedAllowlist(),
			SideloadAllowedTools: config.AllowlistFromSlice([]string{"ro_api", "rw_api"}),
			AllowedProjects:      config.UnrestrictedAllowlist(),
		},
	}
	cfg.Sideload.CustomAPITools = []config.CustomAPIToolConfig{
		{
			ToolName:         "ro_api",
			URL:              upstream.URL,
			Timeout:          config.Duration{Duration: 5 * time.Second},
			MaxRequestBytes:  1024,
			MaxResponseBytes: 4096,
			MaxConcurrent:    2,
			Endpoints:        []config.CustomAPIEndpointConfig{{Name: "get", Path: "/get", Method: "GET"}},
		},
		{
			ToolName:         "rw_api",
			URL:              upstream.URL,
			Timeout:          config.Duration{Duration: 5 * time.Second},
			MaxRequestBytes:  1024,
			MaxResponseBytes: 4096,
			MaxConcurrent:    2,
			Endpoints:        []config.CustomAPIEndpointConfig{{Name: "mutate", Path: "/mutate", Method: "POST"}},
		},
	}

	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("config.Resolve: %v", err)
	}
	authz, err := security.NewAuthorizerFromPolicyView(plan.PolicyView())
	if err != nil {
		t.Fatalf("NewAuthorizerFromPolicyView: %v", err)
	}
	modIface, err := newCustomAPISideloadModule(Dependencies{Config: plan.Config(), Tasks: taskMgr}, authz)
	if err != nil {
		t.Fatalf("newCustomAPISideloadModule: %v", err)
	}
	cmod := modIface.(*customAPISideloadModule)
	defer func() { _ = cmod.Close(context.Background()) }()

	var rwMeta, roMeta *int
	tools := cmod.mod.Tools()
	for i := range tools {
		if tools[i].Name == "rw_api" {
			idx := i
			rwMeta = &idx
		}
		if tools[i].Name == "ro_api" {
			idx := i
			roMeta = &idx
		}
	}
	if rwMeta == nil || roMeta == nil || !tools[*roMeta].AllReadOnly || tools[*rwMeta].AllReadOnly {
		t.Fatalf("unexpected AllReadOnly classification: %+v", tools)
	}

	roCtx := security.WithOAuthClientID(context.Background(), "ro-client")
	if _, err := cmod.makeToolHandler(tools[*rwMeta])(roCtx, nil); err == nil || !strings.Contains(err.Error(), errAccessDenied.Error()) {
		t.Fatalf("expected errAccessDenied for ro-client invoking rw_api, got %v", err)
	}
	devCtx := security.WithOAuthClientID(context.Background(), "dev-client")
	res, err := cmod.makeToolHandler(tools[*rwMeta])(devCtx, nil)
	if err != nil || res == nil || res.IsError {
		t.Fatalf("expected dev-client to invoke rw_api cleanly, got res=%#v err=%v", res, err)
	}
}

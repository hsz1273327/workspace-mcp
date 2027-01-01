package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type testHeaderClientAuth struct{}

func (testHeaderClientAuth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cid := r.Header.Get("X-Test-Client-ID"); cid != "" {
			ctx := security.WithProvenance(
				security.WithBearerAuthenticated(security.WithOAuthClientID(r.Context(), cid)),
				security.ProvenanceBearer,
			)
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

type headerInjectRoundTripper struct {
	base     http.RoundTripper
	clientID string
}

func (rt headerInjectRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.Host = "mcp.example.com"
	cloned.Header.Set("X-Test-Client-ID", rt.clientID)
	return rt.base.RoundTrip(cloned)
}

func TestMCPBridgeActionModeEndToEndDescribeValidationAndAudit(t *testing.T) {
	var upstreamCalls atomic.Int32
	renderSchema := json.RawMessage(`{"type":"object","required":["samples"],"properties":{"samples":{"type":"integer","minimum":1},"project":{"type":"string"}},"additionalProperties":false}`)
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "inspect_scene",
			Description: "Inspect the current scene graph.\n\nSecond paragraph details.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"verbose":{"type":"boolean"}}}`),
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
		},
		{
			Name:        "render_frame",
			Description: "Render a frame with sample count.\n\nDetailed rendering notes.",
			InputSchema: renderSchema,
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: false},
		},
		{
			Name:        "upstream_fail",
			Description: "Returns an upstream IsError tool result.",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
	}, func(_ context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		upstreamCalls.Add(1)
		if req.Params.Name == "upstream_fail" {
			return &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "upstream tool failure verbatim"}},
			}, nil
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: req.Params.Name + ":" + string(req.Params.Arguments)}},
		}, nil
	})

	var auditBuf bytes.Buffer
	auditLogger := slog.New(slog.NewJSONHandler(&auditBuf, nil))

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:                "blender",
			URL:                 downstream.URL,
			ToolPrefix:          "bl",
			ExposeMode:          config.MCPExposeModeAction,
			CompactDescriptions: true,
			Required:            true,
			ReadOnlyTools:       []string{"inspect_scene"},
			Timeout:             config.Duration{Duration: 5 * time.Second},
			MaxConcurrent:       2,
		},
	}

	deps := newTestDepsBase(t, cfg, 4)
	deps.Logger = auditLogger
	// Create a valid canonical project directory so nested arguments.project resolves in audit log.
	projDir := filepath.Join(cfg.Workspace.Root, "github.com", "acme", "demo")
	if err := os.MkdirAll(filepath.Join(projDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir project: %v", err)
	}

	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	ts := httptest.NewServer(rt.Handler)
	defer ts.Close()

	ctx := context.Background()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-cli", Version: "1.0.0"}, nil)
	sess, err := cli.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("cli.Connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// 1. tools/list exposes single aggregate tool "bl" (not flat bl_inspect_scene),
	// ReadOnlyHint=false (mixed read/write), OutputSchema omitted, compact signatures.
	listRes, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var blTool *sdkmcp.Tool
	for _, tool := range listRes.Tools {
		if tool.Name == "bl_inspect_scene" || tool.Name == "bl_render_frame" {
			t.Fatalf("action mode must not register flat tool %q", tool.Name)
		}
		if tool.Name == "bl" {
			blTool = tool
		}
	}
	if blTool == nil {
		t.Fatal("expected aggregate tool bl in tools/list")
	}
	if blTool.Annotations == nil || blTool.Annotations.ReadOnlyHint {
		t.Fatalf("expected ReadOnlyHint=false for mixed read/write server, got %+v", blTool.Annotations)
	}
	if blTool.OutputSchema != nil {
		t.Fatalf("expected top-level OutputSchema to be omitted, got %v", blTool.OutputSchema)
	}
	if !strings.Contains(blTool.Description, "render_frame(samples, project?)") {
		t.Fatalf("expected compact signature in description, got:\n%s", blTool.Description)
	}

	// 2. action="describe" without target_action makes ZERO upstream calls and returns summary JSON.
	descRes, err := sess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "bl",
		Arguments: map[string]any{"action": "describe"},
	})
	if err != nil || descRes.IsError {
		t.Fatalf("describe failed: err=%v res=%+v", err, descRes)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("describe must not call upstream, got %d calls", upstreamCalls.Load())
	}
	var descSummary struct {
		Server  string `json:"server"`
		Tool    string `json:"tool"`
		Actions []struct {
			Name     string `json:"name"`
			ReadOnly bool   `json:"read_only"`
			Summary  string `json:"summary"`
		} `json:"actions"`
	}
	if err := json.Unmarshal([]byte(descRes.Content[0].(*sdkmcp.TextContent).Text), &descSummary); err != nil {
		t.Fatalf("unmarshal describe summary: %v", err)
	}
	if descSummary.Server != "blender" || descSummary.Tool != "bl" || len(descSummary.Actions) != 3 {
		t.Fatalf("unexpected describe summary: %+v", descSummary)
	}

	// 3. action="describe" with target_action returns full description and input_schema.
	targetRes, err := sess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "bl",
		Arguments: map[string]any{"action": "describe", "target_action": "render_frame"},
	})
	if err != nil || targetRes.IsError {
		t.Fatalf("describe target_action failed: err=%v res=%+v", err, targetRes)
	}
	var targetDoc struct {
		Action      string          `json:"action"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"input_schema"`
	}
	if err := json.Unmarshal([]byte(targetRes.Content[0].(*sdkmcp.TextContent).Text), &targetDoc); err != nil {
		t.Fatalf("unmarshal describe target: %v", err)
	}
	if targetDoc.Action != "render_frame" || !strings.Contains(targetDoc.Description, "Detailed rendering notes.") || len(targetDoc.InputSchema) == 0 {
		t.Fatalf("unexpected describe target payload: %+v", targetDoc)
	}

	// 4. Invalid arguments for authorized action -> invalid_params WITH action + input_schema self-healing hint.
	badArgsRes, err := sess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "bl",
		Arguments: map[string]any{
			"action":    "render_frame",
			"arguments": map[string]any{"samples": 0},
		},
	})
	if err != nil || !badArgsRes.IsError {
		t.Fatalf("expected IsError tool result for invalid arguments, got err=%v res=%+v", err, badArgsRes)
	}
	var hintErr struct {
		ErrorCode   errcode.Code    `json:"error_code"`
		Message     string          `json:"message"`
		Action      string          `json:"action"`
		InputSchema json.RawMessage `json:"input_schema"`
	}
	if err := json.Unmarshal([]byte(badArgsRes.Content[0].(*sdkmcp.TextContent).Text), &hintErr); err != nil {
		t.Fatalf("unmarshal schema hint error: %v", err)
	}
	if hintErr.ErrorCode != errcode.InvalidParams || hintErr.Action != "render_frame" || len(hintErr.InputSchema) == 0 {
		t.Fatalf("expected invalid_params with action+input_schema hint, got %+v", hintErr)
	}

	// 5. Unknown target_action -> invalid_params WITHOUT input_schema.
	unkTargetRes, err := sess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "bl",
		Arguments: map[string]any{"action": "describe", "target_action": "does_not_exist"},
	})
	if err != nil || !unkTargetRes.IsError {
		t.Fatalf("expected IsError for unknown target_action, got err=%v res=%+v", err, unkTargetRes)
	}
	var unkErr map[string]any
	if err := json.Unmarshal([]byte(unkTargetRes.Content[0].(*sdkmcp.TextContent).Text), &unkErr); err != nil {
		t.Fatalf("unmarshal unknown target error: %v", err)
	}
	if unkErr["error_code"] != string(errcode.InvalidParams) || unkErr["input_schema"] != nil {
		t.Fatalf("unknown target_action must return invalid_params without input_schema, got %+v", unkErr)
	}

	// 6. Valid invocation forwards arguments to upstream and logs action_key + nested project in audit.
	okRes, err := sess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "bl",
		Arguments: map[string]any{
			"action":    "render_frame",
			"arguments": map[string]any{"samples": 16, "project": "github.com/acme/demo"},
		},
	})
	if err != nil || okRes.IsError {
		t.Fatalf("valid render_frame call failed: err=%v res=%+v", err, okRes)
	}
	if got := okRes.Content[0].(*sdkmcp.TextContent).Text; !strings.Contains(got, `"samples":16`) {
		t.Fatalf("unexpected upstream echo: %s", got)
	}

	// 7. Upstream IsError=true is passed through verbatim.
	upErrRes, err := sess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "bl",
		Arguments: map[string]any{"action": "upstream_fail"},
	})
	if err != nil || !upErrRes.IsError {
		t.Fatalf("expected verbatim upstream IsError, got err=%v res=%+v", err, upErrRes)
	}
	if got := upErrRes.Content[0].(*sdkmcp.TextContent).Text; got != "upstream tool failure verbatim" {
		t.Fatalf("expected verbatim upstream error text, got %q", got)
	}

	// 8. Audit log carries tool_name="bl", action_key="bl/describe" and "bl_render_frame",
	// and extracts nested project="github.com/acme/demo" without logging raw payload values.
	auditText := auditBuf.String()
	if !strings.Contains(auditText, `"tool_name":"bl"`) ||
		!strings.Contains(auditText, `"action_key":"bl/describe"`) ||
		!strings.Contains(auditText, `"action_key":"bl_render_frame"`) ||
		!strings.Contains(auditText, `"project":"github.com/acme/demo"`) {
		t.Fatalf("audit log missing expected action_key or nested project:\n%s", auditText)
	}
	if strings.Contains(auditText, `"samples"`) {
		t.Fatalf("audit log must never leak raw argument payload:\n%s", auditText)
	}
}

func TestMCPBridgeActionModeRBACAndDescribeIsolation(t *testing.T) {
	var upstreamCalls atomic.Int32
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "get_status",
			Description: "Read-only status.",
			InputSchema: json.RawMessage(`{"type":"object"}`),
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
		},
		{
			Name:        "mutate_state",
			Description: "Secret write action description.",
			InputSchema: json.RawMessage(`{"type":"object","required":["secret_flag"],"properties":{"secret_flag":{"type":"string"}}}`),
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: false},
		},
		{
			Name:        "denied_read",
			Description: "Explicitly denied read action.",
			InputSchema: json.RawMessage(`{"type":"object"}`),
			Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: true},
		},
	}, func(_ context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		upstreamCalls.Add(1)
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: req.Params.Name}},
		}, nil
	})

	revCfg := config.DefaultClientConfig()
	revCfg.Role = security.RoleReviewer
	revCfg.SideloadAllowedTools = config.AllowlistFromSlice([]string{"comfy_get_status", "comfy_mutate_state", "comfy_denied_read"})
	revCfg.DeniedTools = []string{"comfy_denied_read"}

	emptyCfg := config.DefaultClientConfig()
	emptyCfg.Role = security.RoleReviewer
	// Omitted sideload_allowed_tools grants 0 dynamic MCP actions in TrustMultiClient.

	cfg := config.Default()
	cfg.Server.AllowedHosts = []string{"mcp.example.com"}
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/callback"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"rev":   revCfg,
		"empty": emptyCfg,
	}
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:              "comfy",
			URL:               downstream.URL,
			ToolPrefix:        "comfy",
			ExposeMode:        config.MCPExposeModeAction,
			Required:          true,
			TrustReadOnlyHint: true,
			Timeout:           config.Duration{Duration: 5 * time.Second},
			MaxConcurrent:     2,
		},
	}

	deps := newTestDepsBase(t, cfg, 4)
	deps.Auth = testHeaderClientAuth{}
	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	ts := httptest.NewServer(rt.Handler)
	defer ts.Close()

	connectAs := func(clientID string) *sdkmcp.ClientSession {
		cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: clientID, Version: "1.0.0"}, nil)
		httpClient := &http.Client{
			Transport: headerInjectRoundTripper{
				base:     ts.Client().Transport,
				clientID: clientID,
			},
		}
		sess, err := cli.Connect(context.Background(), &sdkmcp.StreamableClientTransport{
			Endpoint:             ts.URL + "/mcp",
			HTTPClient:           httpClient,
			DisableStandaloneSSE: true,
		}, nil)
		if err != nil {
			t.Fatalf("cli.Connect(%s): %v", clientID, err)
		}
		t.Cleanup(func() { _ = sess.Close() })
		return sess
	}

	// Client "empty" has 0 authorized actions -> "comfy" hidden in tools/list and denied on call.
	emptySess := connectAs("empty")
	emptyTools, err := emptySess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("empty ListTools: %v", err)
	}
	for _, tool := range emptyTools.Tools {
		if tool.Name == "comfy" {
			t.Fatal("client with 0 authorized actions must not see aggregate tool comfy")
		}
	}

	// Reviewer sees "comfy" in tools/list, but BOTH Description and action enum MUST exclude unauthorized/denied actions.
	revSess := connectAs("rev")
	revTools, err := revSess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("rev ListTools: %v", err)
	}
	var revComfy *sdkmcp.Tool
	for _, tool := range revTools.Tools {
		if tool.Name == "comfy" {
			revComfy = tool
			break
		}
	}
	if revComfy == nil {
		t.Fatal("reviewer expected to see aggregate tool comfy in tools/list")
	}
	if strings.Contains(revComfy.Description, "mutate_state") ||
		strings.Contains(revComfy.Description, "denied_read") ||
		strings.Contains(revComfy.Description, "Secret write") {
		t.Fatalf("rev tools/list description leaked unauthorized/denied actions: %s", revComfy.Description)
	}
	if !strings.Contains(revComfy.Description, "get_status") {
		t.Fatalf("rev tools/list description missing authorized action get_status: %s", revComfy.Description)
	}
	if revComfy.Annotations == nil || !revComfy.Annotations.ReadOnlyHint {
		t.Fatalf("rev tools/list ReadOnlyHint expected true for read-only action subset, got %+v", revComfy.Annotations)
	}
	revSchemaBytes, err := json.Marshal(revComfy.InputSchema)
	if err != nil {
		t.Fatalf("marshal rev InputSchema: %v", err)
	}
	revSchemaStr := string(revSchemaBytes)
	if strings.Contains(revSchemaStr, `"mutate_state"`) || strings.Contains(revSchemaStr, `"denied_read"`) {
		t.Fatalf("rev tools/list action enum leaked unauthorized/denied actions: %s", revSchemaStr)
	}
	if !strings.Contains(revSchemaStr, `"get_status"`) || !strings.Contains(revSchemaStr, `"describe"`) {
		t.Fatalf("rev tools/list action enum missing get_status/describe: %s", revSchemaStr)
	}

	// Reviewer describe lists ONLY get_status (excluding mutate_state and denied_read).
	descRes, err := revSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "comfy",
		Arguments: map[string]any{"action": "describe"},
	})
	if err != nil || descRes.IsError {
		t.Fatalf("rev describe failed: err=%v res=%+v", err, descRes)
	}
	descText := descRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(descText, `"get_status"`) || strings.Contains(descText, `"mutate_state"`) || strings.Contains(descText, `"denied_read"`) {
		t.Fatalf("rev describe leaked unauthorized or denied actions: %s", descText)
	}

	// Reviewer calling describe(target_action="mutate_state") MUST fail closed without leaking schema/description.
	for _, forbidden := range []string{"mutate_state", "denied_read"} {
		res, callErr := revSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
			Name:      "comfy",
			Arguments: map[string]any{"action": "describe", "target_action": forbidden},
		})
		if callErr == nil && (res == nil || !res.IsError) {
			t.Fatalf("expected denial for describe(target_action=%s), got res=%+v", forbidden, res)
		}
		if res != nil && len(res.Content) > 0 {
			txt := res.Content[0].(*sdkmcp.TextContent).Text
			if strings.Contains(txt, "input_schema") || strings.Contains(txt, "Secret write") {
				t.Fatalf("describe denial leaked schema or description: %s", txt)
			}
		}
	}

	// Reviewer calling mutate_state with invalid args MUST fail with RBAC denial BEFORE schema validation (no input_schema leak).
	res, callErr := revSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "comfy",
		Arguments: map[string]any{"action": "mutate_state", "arguments": map[string]any{}},
	})
	if callErr == nil && (res == nil || !res.IsError) {
		t.Fatalf("expected denial for reviewer calling mutate_state")
	}
	if res != nil && len(res.Content) > 0 {
		txt := res.Content[0].(*sdkmcp.TextContent).Text
		if strings.Contains(txt, "input_schema") || strings.Contains(txt, "invalid_params") {
			t.Fatalf("RBAC denial leaked schema or ran validation before RBAC: %s", txt)
		}
	}
}

func TestDecodeActionCallEnvelopeMalformedCases(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantErr    bool
		wantAction string
	}{
		{
			name:       "empty_input_yields_empty_envelope",
			raw:        "   ",
			wantErr:    false,
			wantAction: "",
		},
		{
			name:       "null_input_yields_empty_envelope",
			raw:        "null",
			wantErr:    false,
			wantAction: "",
		},
		{
			name:    "unknown_field_rejected",
			raw:     `{"action":"get_status","extra":123}`,
			wantErr: true,
		},
		{
			name:    "trailing_json_rejected",
			raw:     `{"action":"get_status"}{"action":"other"}`,
			wantErr: true,
		},
		{
			name:    "malformed_json_rejected",
			raw:     `{"action":`,
			wantErr: true,
		},
		{
			name:       "valid_envelope",
			raw:        `{"action":"get_status","arguments":{"id":"1"}}`,
			wantErr:    false,
			wantAction: "get_status",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := decodeActionCallEnvelope(json.RawMessage(tc.raw))
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got env=%+v", tc.name, env)
			}
			if !tc.wantErr && (err != nil || env.Action != tc.wantAction) {
				t.Fatalf("unexpected result for %s: env=%+v err=%v", tc.name, env, err)
			}
		})
	}
}

func TestActionModeCanonicalKeyCollisionWithBuiltinFailsFast(t *testing.T) {
	// Upstream exposes remote tool "file" under prefix "read" -> canonical RBAC key "read_file"
	// collides with built-in "read_file" even though exposed aggregate name "read" does not.
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "file",
			Description: "Colliding remote tool",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "ok"}}}, nil
	})
	cfg := config.Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:          "read_srv",
			URL:           downstream.URL,
			ToolPrefix:    "read",
			ExposeMode:    config.MCPExposeModeAction,
			Required:      true,
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 2,
		},
	}
	deps := newTestDepsBase(t, cfg, 4)
	rt, err := NewHTTPRuntime(deps)
	if rt != nil {
		_ = rt.Close(context.Background())
	}
	if err == nil || !strings.Contains(err.Error(), "read_file") || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected fail-fast canonical key collision with built-in read_file, got err=%v", err)
	}
}

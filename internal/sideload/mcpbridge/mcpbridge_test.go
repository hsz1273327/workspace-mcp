package mcpbridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newMockMCPServer(t *testing.T, mu *sync.Mutex, seenAuth *[]string) *httptest.Server {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "mock-downstream", Version: "1.0.0"}, nil)

	srv.AddTool(&mcp.Tool{
		Name:        "ping",
		Description: "Health check tool",
		InputSchema: map[string]any{"type": "object"},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "pong"}},
		}, nil
	})

	srv.AddTool(&mcp.Tool{
		Name:        "render",
		Description: "Mutating render tool",
		InputSchema: map[string]any{"type": "object"},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "rendered"}},
		}, nil
	})

	srv.AddTool(&mcp.Tool{
		Name:        "hidden",
		Description: "Filtered out by allowed_tools",
		InputSchema: map[string]any{"type": "object"},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: "should-not-run"}},
		}, nil
	})

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return srv
	}, nil)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mu != nil && seenAuth != nil {
			mu.Lock()
			*seenAuth = append(*seenAuth, r.Header.Get("Authorization"))
			mu.Unlock()
		}
		handler.ServeHTTP(w, r)
	}))
}

func TestBridgeDiscoveryFilteringClassificationAndCall(t *testing.T) {
	var mu sync.Mutex
	var seenAuth []string
	ts := newMockMCPServer(t, &mu, &seenAuth)
	defer ts.Close()

	const secret = "super-secret-token-xyz"
	cfg := ServerConfig{
		Name:              "demo",
		Enabled:           true,
		URL:               ts.URL,
		ToolPrefix:        "dm",
		Headers:           map[string]string{"User-Agent": "workspace-mcp-test"},
		HeadersEnv:        map[string]string{"Authorization": "DEMO_TOKEN"},
		AllowedTools:      []string{"ping", "render"},
		ReadOnlyTools:     []string{"ping"},
		TrustReadOnlyHint: false,
		Timeout:           5 * time.Second,
		MaxConcurrent:     2,
		EnvLookup: func(k string) (string, bool) {
			if k == "DEMO_TOKEN" {
				return "Bearer " + secret, true
			}
			return "", false
		},
	}

	b, warnings, err := Start(context.Background(), []ServerConfig{cfg})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = b.Close() }()
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", warnings)
	}

	tools := b.Tools()
	if len(tools) != 2 {
		t.Fatalf("expected 2 filtered tools, got %d: %+v", len(tools), tools)
	}
	if tools[0].ExposedName != "dm_ping" || !tools[0].ReadOnly {
		t.Fatalf("expected dm_ping read-only, got %+v", tools[0])
	}
	if tools[1].ExposedName != "dm_render" || tools[1].ReadOnly {
		t.Fatalf("expected dm_render write (untrusted hint), got %+v", tools[1])
	}

	res, err := b.CallTool(context.Background(), "demo", "ping", map[string]any{})
	if err != nil {
		t.Fatalf("CallTool ping failed: %v", err)
	}
	if res == nil || len(res.Content) != 1 {
		t.Fatalf("unexpected CallTool result: %+v", res)
	}

	if _, err := b.CallTool(context.Background(), "demo", "hidden", nil); err == nil {
		t.Fatal("expected disallowed tool call to fail")
	}

	mu.Lock()
	gotAuth := append([]string(nil), seenAuth...)
	mu.Unlock()
	if len(gotAuth) == 0 || gotAuth[0] != "Bearer "+secret {
		t.Fatalf("expected Authorization header injected, got %v", gotAuth)
	}

	if err := b.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := b.CallTool(context.Background(), "demo", "ping", nil); err == nil {
		t.Fatal("expected CallTool after Close to fail")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.ServerShuttingDown {
		t.Fatalf("expected ServerShuttingDown, got %v", err)
	}
}

func TestBridgeStartupMissingSecretAndRequiredSemantics(t *testing.T) {
	missingCfg := ServerConfig{
		Name:       "opt",
		Enabled:    true,
		URL:        "http://127.0.0.1:1/mcp",
		HeadersEnv: map[string]string{"Authorization": "MISSING_TOKEN"},
		Timeout:    1 * time.Second,
		EnvLookup:  func(string) (string, bool) { return "", false },
	}

	b, warnings, err := Start(context.Background(), []ServerConfig{missingCfg})
	if err != nil {
		t.Fatalf("optional server should fail-open, got err: %v", err)
	}
	defer func() { _ = b.Close() }()
	if len(warnings) != 1 || warnings[0].Code != string(errcode.MissingSecretEnv) {
		t.Fatalf("expected missing_secret_env warning, got %+v", warnings)
	}

	missingCfg.Required = true
	if _, _, err := Start(context.Background(), []ServerConfig{missingCfg}); err == nil {
		t.Fatal("required server with missing secret should fail-fast")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.MissingSecretEnv {
		t.Fatalf("expected missing_secret_env error, got %v", err)
	}
}

func TestBridgeSSRFAndRedirectProtection(t *testing.T) {
	// DNS rebinding: public https:// host resolving to 127.0.0.1 must be rejected.
	rebindCfg := ServerConfig{
		Name:            "rebind",
		Enabled:         true,
		URL:             "https://public.example.com/mcp",
		Required:        true,
		AllowPrivateDNS: false,
		Timeout:         2 * time.Second,
		ResolveIPs: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
	if _, _, err := Start(context.Background(), []ServerConfig{rebindCfg}); err == nil {
		t.Fatal("expected DNS rebinding to private IP to be blocked")
	} else if !strings.Contains(err.Error(), "DNS rebinding") && !strings.Contains(err.Error(), "private IP") {
		t.Fatalf("expected SSRF/DNS rebinding error, got %v", err)
	}

	// Redirect blocked by default.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer redir.Close()

	redirCfg := ServerConfig{
		Name:           "redir",
		Enabled:        true,
		URL:            redir.URL,
		Required:       true,
		AllowRedirects: false,
		Timeout:        2 * time.Second,
	}
	if _, _, err := Start(context.Background(), []ServerConfig{redirCfg}); err == nil {
		t.Fatal("expected redirect to be blocked by default")
	}
}

func TestBridgeTrustReadOnlyHint(t *testing.T) {
	ts := newMockMCPServer(t, nil, nil)
	defer ts.Close()

	b, _, err := Start(context.Background(), []ServerConfig{{
		Name:              "hinted",
		Enabled:           true,
		URL:               ts.URL,
		AllowedTools:      []string{"render"},
		TrustReadOnlyHint: true,
		Timeout:           5 * time.Second,
	}})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = b.Close() }()
	if len(b.Tools()) != 1 || !b.Tools()[0].ReadOnly {
		t.Fatalf("expected ReadOnly=true when TrustReadOnlyHint=true, got %+v", b.Tools())
	}
}

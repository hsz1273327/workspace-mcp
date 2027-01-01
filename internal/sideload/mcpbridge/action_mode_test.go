package mcpbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newCustomMockMCPServer(t *testing.T, tools []*mcp.Tool) *httptest.Server {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "mock-custom", Version: "1.0.0"}, nil)
	for _, tool := range tools {
		tool := tool
		srv.AddTool(tool, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: tool.Name}},
			}, nil
		})
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	return httptest.NewServer(handler)
}

func TestActionModeStage2PerServerValidation(t *testing.T) {
	t.Run("remote tool literally named describe rejected", func(t *testing.T) {
		ts := newCustomMockMCPServer(t, []*mcp.Tool{
			{Name: "describe", Description: "Reserved name", InputSchema: map[string]any{"type": "object"}},
		})
		defer ts.Close()

		cfg := ServerConfig{
			Name:       "svc",
			Enabled:    true,
			URL:        ts.URL,
			ToolPrefix: "svc",
			ExposeMode: config.MCPExposeModeAction,
			Required:   true,
			Timeout:    5 * time.Second,
		}
		if _, _, err := Start(context.Background(), []ServerConfig{cfg}); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("expected reserved describe error, got %v", err)
		}

		cfg.Required = false
		b, warnings, err := Start(context.Background(), []ServerConfig{cfg})
		if err != nil {
			t.Fatalf("optional server should skip with warning, got err: %v", err)
		}
		defer func() { _ = b.Close() }()
		if len(warnings) != 1 || len(b.Servers()) != 0 {
			t.Fatalf("expected 1 warning and 0 servers, got warnings=%+v servers=%+v", warnings, b.Servers())
		}
	})

	t.Run("zero allowed tools rejected in action mode", func(t *testing.T) {
		ts := newCustomMockMCPServer(t, []*mcp.Tool{
			{Name: "ping", Description: "Ping", InputSchema: map[string]any{"type": "object"}},
		})
		defer ts.Close()

		cfg := ServerConfig{
			Name:         "empty",
			Enabled:      true,
			URL:          ts.URL,
			ToolPrefix:   "empty",
			ExposeMode:   config.MCPExposeModeAction,
			AllowedTools: []string{"nonexistent"},
			Required:     true,
			Timeout:      5 * time.Second,
		}
		if _, _, err := Start(context.Background(), []ServerConfig{cfg}); err == nil || !strings.Contains(err.Error(), "0 allowed") {
			t.Fatalf("expected 0 allowed tools error, got %v", err)
		}
	})

	t.Run("unsupported inputSchema rejected in action mode", func(t *testing.T) {
		ts := newCustomMockMCPServer(t, []*mcp.Tool{
			{
				Name:        "badschema",
				Description: "Has forbidden $id",
				InputSchema: map[string]any{
					"$id":  "https://example.com/external.json",
					"type": "object",
				},
			},
		})
		defer ts.Close()

		cfg := ServerConfig{
			Name:       "bad",
			Enabled:    true,
			URL:        ts.URL,
			ToolPrefix: "bad",
			ExposeMode: config.MCPExposeModeAction,
			Required:   true,
			Timeout:    5 * time.Second,
		}
		if _, _, err := Start(context.Background(), []ServerConfig{cfg}); err == nil || !strings.Contains(err.Error(), "inputSchema unsupported") {
			t.Fatalf("expected unsupported inputSchema error, got %v", err)
		}
	})
}

func TestStage3GlobalDualNamespaceCollisionsAlwaysFailFast(t *testing.T) {
	t.Run("direct exposed name collides with action aggregate prefix", func(t *testing.T) {
		tsA := newCustomMockMCPServer(t, []*mcp.Tool{
			{Name: "bar", Description: "Bar", InputSchema: map[string]any{"type": "object"}},
		})
		defer tsA.Close()
		tsB := newCustomMockMCPServer(t, []*mcp.Tool{
			{Name: "baz", Description: "Baz", InputSchema: map[string]any{"type": "object"}},
		})
		defer tsB.Close()

		_, _, err := Start(context.Background(), []ServerConfig{
			{Name: "a", Enabled: true, URL: tsA.URL, ToolPrefix: "foo", ExposeMode: config.MCPExposeModeDirect, Required: false, Timeout: 5 * time.Second},
			{Name: "b", Enabled: true, URL: tsB.URL, ToolPrefix: "foo_bar", ExposeMode: config.MCPExposeModeAction, Required: false, Timeout: 5 * time.Second},
		})
		if err == nil || !strings.Contains(err.Error(), "collides") {
			t.Fatalf("expected fail-fast exposed collision even when required=false, got %v", err)
		}
	})

	t.Run("cross-server canonical RBAC key collision fails fast", func(t *testing.T) {
		tsA := newCustomMockMCPServer(t, []*mcp.Tool{
			{Name: "bar_baz", Description: "BarBaz", InputSchema: map[string]any{"type": "object"}},
		})
		defer tsA.Close()
		tsB := newCustomMockMCPServer(t, []*mcp.Tool{
			{Name: "baz", Description: "Baz", InputSchema: map[string]any{"type": "object"}},
		})
		defer tsB.Close()

		_, _, err := Start(context.Background(), []ServerConfig{
			{Name: "a", Enabled: true, URL: tsA.URL, ToolPrefix: "foo", ExposeMode: config.MCPExposeModeAction, Required: false, Timeout: 5 * time.Second},
			{Name: "b", Enabled: true, URL: tsB.URL, ToolPrefix: "foo_bar", ExposeMode: config.MCPExposeModeAction, Required: false, Timeout: 5 * time.Second},
		})
		if err == nil || !strings.Contains(err.Error(), "canonical RBAC key") {
			t.Fatalf("expected fail-fast canonical RBAC key collision, got %v", err)
		}
	})
}

func TestCompactDescriptionsFormattingAndCaps(t *testing.T) {
	longPara := strings.Repeat("word ", 60) + "\n\nSecond paragraph should be dropped."
	if got := FormatDirectDescription(longPara, false); got != strings.TrimSpace(longPara) {
		t.Fatalf("compact=false should preserve full description")
	}
	compactDirect := FormatDirectDescription(longPara, true)
	if utf8.RuneCountInString(compactDirect) > MaxDirectCompactRunes {
		t.Fatalf("compact direct exceeded %d runes: %d", MaxDirectCompactRunes, utf8.RuneCountInString(compactDirect))
	}
	if !strings.HasSuffix(compactDirect, "...") || strings.Contains(compactDirect, "Second paragraph") {
		t.Fatalf("unexpected compact direct description: %q", compactDirect)
	}

	rawSchema := json.RawMessage(`{
		"type": "object",
		"required": ["scene"],
		"properties": {
			"scene": {"type": "string"},
			"samples": {"type": "integer"},
			"camera": {"type": "string"}
		}
	}`)
	ds := DiscoveredServer{
		Name:                "blender",
		ToolPrefix:          "bl",
		ExposeMode:          config.MCPExposeModeAction,
		CompactDescriptions: true,
		Actions: []DiscoveredTool{
			{
				RemoteName:            "render",
				Description:           strings.Repeat("renders a frame ", 20) + "\n\nDetailed notes.",
				NormalizedInputSchema: rawSchema,
			},
		},
	}
	aggCompact := FormatActionServerDescription(ds)
	if !strings.Contains(aggCompact, "render(scene, camera?, samples?)") {
		t.Fatalf("expected compact signature in aggregate description, got:\n%s", aggCompact)
	}
	if !strings.Contains(aggCompact, `action="describe"`) {
		t.Fatalf("expected describe guidance footer, got:\n%s", aggCompact)
	}
	for _, line := range strings.Split(aggCompact, "\n") {
		if strings.HasPrefix(line, "render(") && utf8.RuneCountInString(line) > MaxActionCompactLineRunes {
			t.Fatalf("compact action line exceeded %d runes: %d", MaxActionCompactLineRunes, utf8.RuneCountInString(line))
		}
	}

	// Verify 4 KiB total cap with multi-byte UTF-8 characters.
	var many []DiscoveredTool
	for i := 0; i < 60; i++ {
		many = append(many, DiscoveredTool{
			RemoteName:            "action_" + strings.Repeat("x", 10),
			Description:           strings.Repeat("中文描述信息", 25),
			NormalizedInputSchema: json.RawMessage(`{"type":"object"}`),
		})
	}
	bigDS := DiscoveredServer{
		Name:                "huge",
		ToolPrefix:          "huge",
		ExposeMode:          config.MCPExposeModeAction,
		CompactDescriptions: false,
		Actions:             many,
	}
	bigDesc := FormatActionServerDescription(bigDS)
	if len(bigDesc) > MaxAggregateDescriptionBytes {
		t.Fatalf("aggregate description exceeded 4 KiB: %d bytes", len(bigDesc))
	}
	if !utf8.ValidString(bigDesc) {
		t.Fatalf("truncated aggregate description is not valid UTF-8")
	}
	if !strings.Contains(bigDesc, "...") || !strings.Contains(bigDesc, `action="describe"`) {
		t.Fatalf("expected ellipsis and describe guidance in truncated aggregate description: %q", bigDesc)
	}
}

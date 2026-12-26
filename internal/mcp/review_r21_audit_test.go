package mcp

import (
	"context"
	"encoding/json"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/preview"
)

func TestCreatePreviewLink_HugeTTLMinutesClampsToMax_R21(t *testing.T) {
	deps := newTestDeps(t, true)
	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "owner", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "sample.txt"), []byte("preview payload\n"), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	defaultTTL := 5 * time.Minute
	maxTTL := 2 * time.Hour
	previewSvc, err := preview.NewService(preview.Options{
		Store:         newMemPreviewStore(),
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("mcp-preview-test-secret-key-32bytes"),
		DefaultTTL:    defaultTTL,
		MaxTTL:        maxTTL,
		MaxFileBytes:  1024 * 1024,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	deps.Config.Preview.RedisURL = "redis://127.0.0.1:6379/0"
	deps.Config.Preview.PublicURL = "https://mcp.example.com"
	deps.Preview = previewSvc

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "preview-ttl-test", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	before := time.Now()
	callRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "create_preview_link",
		Arguments: map[string]any{
			"path":        "github.com/owner/demo/sample.txt",
			"ttl_minutes": math.MaxInt64 / 2,
		},
	})
	if err != nil {
		t.Fatalf("CallTool create_preview_link: %v", err)
	}
	var out struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if len(callRes.Content) == 0 {
		t.Fatal("empty tool response content")
	}
	if err := json.Unmarshal([]byte(callRes.Content[0].(*sdkmcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	gotTTL := out.ExpiresAt.Sub(before)
	if gotTTL < maxTTL-time.Minute || gotTTL > maxTTL+time.Minute {
		t.Fatalf("expected huge ttl_minutes to clamp to maxTTL=%v (not fall back to defaultTTL=%v), got %v", maxTTL, defaultTTL, gotTTL)
	}
}

package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestCreatePreviewLinkGalleryModeAndPathGuard(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Preview.RedisURL = "redis://127.0.0.1:6379/0"
	deps.Config.Preview.PublicURL = "https://mcp.example.com"
	previewSvc, err := preview.NewService(preview.Options{
		Store:         newMemPreviewStore(),
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("mcp-gallery-test-secret-key-32bytes"),
		DefaultTTL:    30 * time.Minute,
		MaxTTL:        2 * time.Hour,
		MaxFileBytes:  1024 * 1024,
	})
	if err != nil {
		t.Fatalf("preview.NewService: %v", err)
	}
	deps.Preview = previewSvc

	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "org", "sample")
	if err := os.WriteFile(filepath.Join(repoDir, "a.png"), makeTinyTestPNG(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "b.wav"), []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00"), 0o644); err != nil {
		t.Fatal(err)
	}

	session, cleanup := connectTestSession(t, deps)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	alias := security.WorkspaceAlias("github.com/org/sample")
	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "create_preview_link",
		Arguments: map[string]any{
			"title": "UI & Audio Check",
			"items": []map[string]any{
				{"path": alias + "/a.png", "label": "Frame A"},
				{"path": alias + "/b.wav", "label": "SFX B"},
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("create_preview_link gallery failed: res=%+v err=%v", res, err)
	}
	var out preview.GalleryCreateResult
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &out); err != nil {
		t.Fatalf("unmarshal gallery result: %v", err)
	}
	if out.ItemCount != 2 || !strings.HasPrefix(out.URL, "https://mcp.example.com/preview/") {
		t.Fatalf("unexpected gallery result: %+v", out)
	}

	// Traversal path in items must be rejected.
	badRes, badErr := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "create_preview_link",
		Arguments: map[string]any{
			"items": []map[string]any{
				{"path": alias + "/../../etc/passwd"},
			},
		},
	})
	if badErr == nil && (badRes == nil || !badRes.IsError) {
		t.Fatal("expected traversal path in gallery items to be rejected")
	}
}

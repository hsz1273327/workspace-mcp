package mcp

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func makeTinyTestPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 10, G: 200, B: 100, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func connectTestSession(t *testing.T, deps Dependencies) (*sdkmcp.ClientSession, func()) {
	t.Helper()
	handler, err := NewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "assets-test-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		cancel()
		ts.Close()
		t.Fatalf("Connect: %v", err)
	}
	return session, func() {
		_ = session.Close()
		cancel()
		ts.Close()
	}
}

func toolNamesSet(t *testing.T, session *sdkmcp.ClientSession) map[string]bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := session.ListTools(ctx, &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make(map[string]bool, len(res.Tools))
	for _, tool := range res.Tools {
		names[tool.Name] = true
	}
	return names
}

func TestConditionalInboxToolRegistration(t *testing.T) {
	// 1. Default config (no inbox_dir): read_image present, inbox tools absent
	deps := newTestDeps(t, true)
	session, cleanup := connectTestSession(t, deps)
	names := toolNamesSet(t, session)
	cleanup()

	if !names["read_image"] {
		t.Fatal("expected read_image to always be registered")
	}
	for _, absent := range []string{"list_inbox", "import_asset", "sync_inbox"} {
		if names[absent] {
			t.Fatalf("expected %q NOT to be registered when assets.inbox_dir is empty", absent)
		}
	}

	// 2. With inbox_dir only: list_inbox and import_asset registered, sync_inbox still absent
	deps2 := newTestDeps(t, true)
	deps2.Config.Assets.InboxDir = t.TempDir()
	session2, cleanup2 := connectTestSession(t, deps2)
	names2 := toolNamesSet(t, session2)
	cleanup2()

	if !names2["list_inbox"] || !names2["import_asset"] {
		t.Fatal("expected list_inbox and import_asset to be registered when assets.inbox_dir is set")
	}
	if names2["sync_inbox"] {
		t.Fatal("expected sync_inbox NOT to be registered when assets.sync_url is empty")
	}
}

func TestSyncInboxImportAssetAndReadImageEndToEnd(t *testing.T) {
	deps := newTestDeps(t, true)
	inboxDir := t.TempDir()
	pngBytes := makeTinyTestPNG(t)

	// Mock rclone rcd sidecar that writes a new PNG into inboxDir when sync_inbox is triggered
	syncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := os.MkdirAll(filepath.Join(inboxDir, "godot"), 0o755); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := os.WriteFile(filepath.Join(inboxDir, "godot", "hero.png"), pngBytes, 0o644); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"synced":true}`))
	}))
	defer syncSrv.Close()

	deps.Config.Assets.InboxDir = inboxDir
	deps.Config.Assets.SyncURL = syncSrv.URL + "/sync/copy"

	session, cleanup := connectTestSession(t, deps)
	defer cleanup()

	names := toolNamesSet(t, session)
	if !names["sync_inbox"] || !names["list_inbox"] || !names["import_asset"] || !names["read_image"] {
		t.Fatalf("expected all asset tools to be registered, got %v", names)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Trigger immediate sync
	syncRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sync_inbox"})
	if err != nil {
		t.Fatalf("CallTool sync_inbox: %v", err)
	}
	if syncRes.IsError {
		t.Fatalf("sync_inbox returned error: %+v", syncRes)
	}

	// 2. List inbox and confirm synced asset appears
	listRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{Name: "list_inbox"})
	if err != nil {
		t.Fatalf("CallTool list_inbox: %v", err)
	}
	listText, ok := listRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(listText.Text, "godot/hero.png") {
		t.Fatalf("unexpected list_inbox output: %#v", listRes.Content[0])
	}

	// 3. Import asset into repository via dot-free workspace alias
	alias := security.WorkspaceAlias("github.com/org/sample")
	impRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "import_asset",
		Arguments: map[string]any{
			"source": "godot/hero.png",
			"dest":   alias + "/assets/hero.png",
		},
	})
	if err != nil {
		t.Fatalf("CallTool import_asset: %v", err)
	}
	if impRes.IsError {
		t.Fatalf("import_asset returned error: %+v", impRes)
	}

	// 4. Inspect imported asset via read_image and verify native MCP ImageContent
	imgRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "read_image",
		Arguments: map[string]any{
			"path": alias + "/assets/hero.png",
		},
	})
	if err != nil {
		t.Fatalf("CallTool read_image: %v", err)
	}
	if len(imgRes.Content) < 2 {
		t.Fatalf("expected TextContent + ImageContent from read_image, got %d items", len(imgRes.Content))
	}
	imgContent, ok := imgRes.Content[1].(*sdkmcp.ImageContent)
	if !ok {
		t.Fatalf("expected second content block to be *sdkmcp.ImageContent, got %T", imgRes.Content[1])
	}
	if imgContent.MIMEType != "image/png" || !bytes.Equal(imgContent.Data, pngBytes) {
		t.Fatalf("unexpected ImageContent: mime=%q len=%d", imgContent.MIMEType, len(imgContent.Data))
	}
}

func TestSyncInboxAsyncJobIDOverMCP(t *testing.T) {
	deps := newTestDeps(t, true)
	inboxDir := t.TempDir()
	pngBytes := makeTinyTestPNG(t)

	ready := false
	syncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/copy":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jobid":7}`))
		case "/job/status":
			w.WriteHeader(http.StatusOK)
			if !ready {
				_, _ = w.Write([]byte(`{"finished":false,"success":false,"error":"","duration":1.2}`))
				return
			}
			if err := os.MkdirAll(filepath.Join(inboxDir, "art"), 0o755); err == nil {
				_ = os.WriteFile(filepath.Join(inboxDir, "art", "hi-res.png"), pngBytes, 0o644)
			}
			_, _ = w.Write([]byte(`{"finished":true,"success":true,"error":"","duration":2.8}`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer syncSrv.Close()

	deps.Config.Assets.InboxDir = inboxDir
	deps.Config.Assets.SyncURL = syncSrv.URL + "/sync/copy"
	deps.Config.Assets.SyncPayload = `{"srcFs":"gdrive:share","dstFs":"/assets-inbox","_async":true}`

	session, cleanup := connectTestSession(t, deps)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	trigRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{Name: "sync_inbox"})
	if err != nil || trigRes.IsError {
		t.Fatalf("async sync_inbox trigger failed: res=%+v err=%v", trigRes, err)
	}
	trigText, ok := trigRes.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(trigText.Text, `"async":true`) || !strings.Contains(trigText.Text, `"job_id":7`) {
		t.Fatalf("unexpected async trigger output: %#v", trigRes.Content[0])
	}

	poll1, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sync_inbox",
		Arguments: map[string]any{"job_id": 7},
	})
	if err != nil || poll1.IsError {
		t.Fatalf("sync_inbox(job_id=7) running poll failed: res=%+v err=%v", poll1, err)
	}
	poll1Text := poll1.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(poll1Text, `"finished":false`) {
		t.Fatalf("expected finished:false while in flight, got: %s", poll1Text)
	}

	ready = true
	poll2, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "sync_inbox",
		Arguments: map[string]any{"job_id": 7},
	})
	if err != nil || poll2.IsError {
		t.Fatalf("sync_inbox(job_id=7) completed poll failed: res=%+v err=%v", poll2, err)
	}
	poll2Text := poll2.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(poll2Text, `"finished":true`) || !strings.Contains(poll2Text, `"success":true`) {
		t.Fatalf("expected finished:true and success:true, got: %s", poll2Text)
	}

	listRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{Name: "list_inbox"})
	if err != nil || listRes.IsError {
		t.Fatalf("list_inbox after async sync failed: res=%+v err=%v", listRes, err)
	}
	listText := listRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(listText, "art/hi-res.png") {
		t.Fatalf("expected art/hi-res.png in list_inbox, got: %s", listText)
	}
}

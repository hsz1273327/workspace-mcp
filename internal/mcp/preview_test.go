package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/preview"
)

type memPreviewStore struct {
	mu   sync.Mutex
	data map[string]preview.Artifact
}

func newMemPreviewStore() *memPreviewStore {
	return &memPreviewStore{data: make(map[string]preview.Artifact)}
}

func (m *memPreviewStore) Ping(_ context.Context) error { return nil }

func (m *memPreviewStore) Put(_ context.Context, art preview.Artifact, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := art
	copied.Data = append([]byte(nil), art.Data...)
	m.data[art.ID] = copied
	return nil
}

func (m *memPreviewStore) Get(_ context.Context, id string) (preview.Artifact, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	art, ok := m.data[id]
	return art, ok, nil
}

func (m *memPreviewStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, id)
	return nil
}

func TestConditionalPreviewToolRegistrationAndServing(t *testing.T) {
	// 1. Default deps (Preview == nil): create_preview_link must NOT be registered.
	depsDisabled := newTestDeps(t, true)
	sessionDisabled, cleanupDisabled := connectTestSession(t, depsDisabled)
	namesDisabled := toolNamesSet(t, sessionDisabled)
	cleanupDisabled()

	if namesDisabled["create_preview_link"] {
		t.Fatal("expected create_preview_link NOT to be registered when preview service is nil")
	}

	// 2. With Preview configured: create_preview_link is registered and serves signed URLs.
	deps := newTestDeps(t, true)
	repoDir := filepath.Join(deps.Config.Workspace.Root, "github.com", "owner", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	midiBytes := []byte("MThd\x00\x00\x00\x06\x00\x01\x00\x01\x00\x60")
	if err := os.WriteFile(filepath.Join(repoDir, "draft.mid"), midiBytes, 0o600); err != nil {
		t.Fatalf("write midi: %v", err)
	}

	store := newMemPreviewStore()
	previewSvc, err := preview.NewService(preview.Options{
		Store:         store,
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("mcp-preview-test-secret-key-32bytes"),
		DefaultTTL:    30 * time.Minute,
		MaxTTL:        2 * time.Hour,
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
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "preview-test-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	names := toolNamesSet(t, session)
	if !names["create_preview_link"] {
		t.Fatal("expected create_preview_link to be registered when preview service is configured")
	}

	callRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "create_preview_link",
		Arguments: map[string]any{
			"path":        "github.com/owner/demo/draft.mid",
			"ttl_minutes": 10,
		},
	})
	if err != nil {
		t.Fatalf("CallTool create_preview_link: %v", err)
	}
	if callRes.IsError || len(callRes.Content) == 0 {
		t.Fatalf("unexpected tool error result: %+v", callRes)
	}
	txt, ok := callRes.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", callRes.Content[0])
	}
	var parsed preview.CreateResult
	if err := json.Unmarshal([]byte(txt.Text), &parsed); err != nil {
		t.Fatalf("unmarshal create_preview_link result: %v", err)
	}
	if !strings.HasPrefix(parsed.URL, "https://mcp.example.com/preview/") {
		t.Fatalf("unexpected preview URL: %s", parsed.URL)
	}

	// Fetch the signed link through the mounted HTTP handler.
	relURL := strings.TrimPrefix(parsed.URL, "https://mcp.example.com")
	resp, err := ts.Client().Get(ts.URL + relURL)
	if err != nil {
		t.Fatalf("GET preview link: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for signed preview link, got %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read preview body: %v", err)
	}
	if string(body) != string(midiBytes) {
		t.Fatalf("preview body mismatch: got %q, want %q", string(body), string(midiBytes))
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff header, got %q", got)
	}
}

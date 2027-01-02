package mcpbridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/redact"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type stubRoundTripper struct {
	calls int
}

func (s *stubRoundTripper) RoundTrip(_ *http.Request) (*http.Response, error) {
	s.calls++
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
		Header:     make(http.Header),
	}, nil
}

func TestBridgeRoundTripperOriginAndBasePathGate(t *testing.T) {
	baseURL, err := url.Parse("http://127.0.0.1:8080/base")
	if err != nil {
		t.Fatalf("parse baseURL: %v", err)
	}
	stub := &stubRoundTripper{}
	rt := &bridgeRoundTripper{
		base:             stub,
		baseURL:          baseURL,
		headers:          http.Header{"X-Test": []string{"1"}},
		maxResponseBytes: 1024,
	}

	// 1. Matching origin + base sub-path allowed.
	reqOK, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8080/base/mcp", nil)
	resp, err := rt.RoundTrip(reqOK)
	if err != nil {
		t.Fatalf("expected matching origin+path to succeed, got %v", err)
	}
	_ = resp.Body.Close()
	if stub.calls != 1 {
		t.Fatalf("stub.calls = %d, want 1", stub.calls)
	}

	// 2. Foreign scheme/host denied with RedirectBlocked.
	for _, badURL := range []string{
		"https://127.0.0.1:8080/base/mcp",
		"http://evil.example:8080/base/mcp",
		"http://127.0.0.1:8080/base2/mcp",
		"http://127.0.0.1:8080/other",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, badURL, nil)
		_, err := rt.RoundTrip(req)
		if err == nil {
			t.Fatalf("RoundTrip(%s) unexpectedly succeeded", badURL)
		}
		if code, ok := errcode.CodeOf(err); !ok || code != errcode.RedirectBlocked {
			t.Fatalf("RoundTrip(%s) code = (%q, %v), want RedirectBlocked (err=%v)", badURL, code, ok, err)
		}
	}
}

func TestBridgeInFlightCancellationAttribution(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})

	srv := mcp.NewServer(&mcp.Implementation{Name: "slow-downstream", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{
		Name:        "slow_op",
		Description: "blocks until canceled",
		InputSchema: map[string]any{"type": "object"},
	}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		started <- struct{}{}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil
		}
	})
	handler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server { return srv }, nil)
	ts := httptest.NewServer(handler)
	defer func() {
		close(release)
		ts.Close()
	}()

	// Subtest 1: Client context cancel returns raw context.Canceled.
	b1, _, err := Start(context.Background(), []ServerConfig{{
		Name:     "slow",
		Enabled:  true,
		URL:      ts.URL,
		Required: true,
		Timeout:  5 * time.Second,
	}})
	if err != nil {
		t.Fatalf("Start b1: %v", err)
	}
	defer func() { _ = b1.Close() }()

	callCtx, cancelCall := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, callErr := b1.CallTool(callCtx, "slow", "slow_op", map[string]any{})
		errCh <- callErr
	}()
	<-started
	cancelCall()
	if gotErr := <-errCh; !errors.Is(gotErr, context.Canceled) {
		t.Fatalf("client cancel returned %v, want context.Canceled", gotErr)
	}

	// Subtest 2: Server shutdown (CancelActive / Close) returns errcode.ServerShuttingDown.
	b2, _, err := Start(context.Background(), []ServerConfig{{
		Name:     "slow",
		Enabled:  true,
		URL:      ts.URL,
		Required: true,
		Timeout:  5 * time.Second,
	}})
	if err != nil {
		t.Fatalf("Start b2: %v", err)
	}
	errCh2 := make(chan error, 1)
	go func() {
		_, callErr := b2.CallTool(context.Background(), "slow", "slow_op", map[string]any{})
		errCh2 <- callErr
	}()
	<-started
	b2.CancelActive()
	gotErr2 := <-errCh2
	if code, ok := errcode.CodeOf(gotErr2); !ok || code != errcode.ServerShuttingDown {
		t.Fatalf("shutdown cancel returned code=(%q, %v) err=%v, want ServerShuttingDown", code, ok, gotErr2)
	}
	_ = b2.Close()
}

type zeroProgressReader struct{}

func (zeroProgressReader) Read(_ []byte) (int, error) { return 0, nil }
func (zeroProgressReader) Close() error               { return nil }

func TestBridgeEdgeCasesAndDescriptionBounds(t *testing.T) {
	// 1. Exposed-namespace collision between action aggregate prefix and an existing exposed tool.
	seenExposed := map[string]string{"foo_bar": "srv1/bar"}
	seenCanonical := map[string]string{"foo_bar": "srv1/bar"}
	ds := DiscoveredServer{
		Name:       "srv2",
		ToolPrefix: "foo_bar",
		ExposeMode: config.MCPExposeModeAction,
		Actions:    []DiscoveredTool{{RemoteName: "baz", ExposedName: "foo_bar_baz"}},
	}
	if err := registerServerNamespaces(ds, seenExposed, seenCanonical, redact.New()); err == nil {
		t.Fatal("expected registerServerNamespaces to reject exposed aggregate collision")
	}

	// 2. Non-compact FormatDirectDescription caps oversized descriptions.
	huge := strings.Repeat("a", MaxDirectDescriptionRunes+500)
	got := FormatDirectDescription(huge, false)
	if utf8.RuneCountInString(got) > MaxDirectDescriptionRunes || !strings.HasSuffix(got, "...") {
		t.Fatalf("FormatDirectDescription non-compact len=%d, want <= %d with ellipsis", utf8.RuneCountInString(got), MaxDirectDescriptionRunes)
	}

	// 3. truncateRunes maxRunes <= 3.
	if got := truncateRunes("abcdef", 3); got != "abc" {
		t.Fatalf("truncateRunes(\"abcdef\", 3) = %q, want \"abc\"", got)
	}
	if got := truncateRunes("abcdef", 0); got != "" {
		t.Fatalf("truncateRunes(\"abcdef\", 0) = %q, want \"\"", got)
	}

	// 4. sanitizeAnnotations preserves Title.
	ann := sanitizeAnnotations(&mcp.ToolAnnotations{Title: "Keep Me", ReadOnlyHint: true}, false)
	if ann.Title != "Keep Me" || ann.ReadOnlyHint {
		t.Fatalf("sanitizeAnnotations = %+v, want Title='Keep Me' and ReadOnlyHint=false", ann)
	}

	// 5. compileActionInputSchema nil / null / []byte defaults to {"type":"object"}.
	for _, raw := range []any{nil, []byte("null"), json.RawMessage("null"), []byte("   ")} {
		norm, compiled, err := compileActionInputSchema(raw)
		if err != nil || compiled == nil || string(norm) != `{"type":"object"}` {
			t.Fatalf("compileActionInputSchema(%#v) = (%q, %v, %v), want default object schema", raw, string(norm), compiled, err)
		}
	}

	// 6. filterAndClassifyTools rejects empty and duplicate remote tool names.
	cfg := ServerConfig{Name: "srv"}
	if _, _, err := filterAndClassifyTools(cfg, "srv", config.MCPExposeModeDirect, []*mcp.Tool{{Name: ""}}, redact.New()); err == nil {
		t.Fatal("expected filterAndClassifyTools to reject empty remote tool name")
	}
	if _, _, err := filterAndClassifyTools(cfg, "srv", config.MCPExposeModeDirect, []*mcp.Tool{{Name: "dup"}, {Name: "dup"}}, redact.New()); err == nil {
		t.Fatal("expected filterAndClassifyTools to reject duplicate remote tool name")
	}

	// 7. boundedReadCloser avoids returning (0, nil) at/over limit.
	brc := &boundedReadCloser{rc: zeroProgressReader{}, limit: 0, read: 0}
	buf := make([]byte, 8)
	if n, err := brc.Read(buf); n != 0 || !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("boundedReadCloser.Read = (%d, %v), want (0, io.ErrNoProgress)", n, err)
	}
}

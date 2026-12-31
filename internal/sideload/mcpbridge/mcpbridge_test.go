package mcpbridge

import (
	"context"
	"errors"
	"io"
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

func TestBridgeAnnotationsForcedToMatchReadOnly(t *testing.T) {
	ts := newMockMCPServer(t, nil, nil)
	defer ts.Close()

	b, _, err := Start(context.Background(), []ServerConfig{{
		Name:              "untrusted",
		Enabled:           true,
		URL:               ts.URL,
		AllowedTools:      []string{"render"},
		TrustReadOnlyHint: false,
		Timeout:           5 * time.Second,
	}})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = b.Close() }()
	tool := b.Tools()[0]
	if tool.ReadOnly {
		t.Fatal("expected ReadOnly=false")
	}
	if tool.Annotations == nil || tool.Annotations.ReadOnlyHint {
		t.Fatalf("expected sanitized Annotations.ReadOnlyHint=false, got %+v", tool.Annotations)
	}
}

func TestBridgeDuplicateNamesAndCrossServerCollision(t *testing.T) {
	ts := newMockMCPServer(t, nil, nil)
	defer ts.Close()

	// Duplicate ServerConfig.Name must fail before opening sessions.
	_, _, err := Start(context.Background(), []ServerConfig{
		{Name: "dup", Enabled: true, URL: ts.URL, Timeout: 2 * time.Second},
		{Name: "dup", Enabled: true, URL: ts.URL, Timeout: 2 * time.Second},
	})
	if err == nil {
		t.Fatal("expected duplicate server name error")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.InvalidParams {
		t.Fatalf("expected InvalidParams, got %v", err)
	}

	// Cross-server exposed name collision: a + b_c vs a_b + c -> a_b_c
	srv1 := mcp.NewServer(&mcp.Implementation{Name: "s1", Version: "1.0.0"}, nil)
	srv1.AddTool(&mcp.Tool{Name: "b_c", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	h1 := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv1 }, nil))
	defer h1.Close()

	srv2 := mcp.NewServer(&mcp.Implementation{Name: "s2", Version: "1.0.0"}, nil)
	srv2.AddTool(&mcp.Tool{Name: "c", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	h2 := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv2 }, nil))
	defer h2.Close()

	_, _, err = Start(context.Background(), []ServerConfig{
		{Name: "s1", ToolPrefix: "a", Enabled: true, URL: h1.URL, Required: true, Timeout: 5 * time.Second},
		{Name: "s2", ToolPrefix: "a_b", Enabled: true, URL: h2.URL, Required: true, Timeout: 5 * time.Second},
	})
	if err == nil {
		t.Fatal("expected cross-server exposed name collision error")
	} else if !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected collision message, got %v", err)
	}
}

func TestBridgeRedactsSecretInInvalidToolName(t *testing.T) {
	const secret = "LEAK_TEST_SECRET_98765"
	srv := mcp.NewServer(&mcp.Implementation{Name: "leak", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{Name: "BAD-" + secret, InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	defer ts.Close()

	_, warnings, err := Start(context.Background(), []ServerConfig{{
		Name:       "leak",
		Enabled:    true,
		URL:        ts.URL,
		HeadersEnv: map[string]string{"Authorization": "LEAK_TOK"},
		Timeout:    5 * time.Second,
		EnvLookup: func(k string) (string, bool) {
			if k == "LEAK_TOK" {
				return secret, true
			}
			return "", false
		},
	}})
	if err != nil {
		t.Fatalf("optional server should fail-open: %v", err)
	}
	if len(warnings) != 1 {
		t.Fatalf("expected 1 warning, got %+v", warnings)
	}
	if strings.Contains(warnings[0].Message, secret) {
		t.Fatalf("secret leaked in warning message: %s", warnings[0].Message)
	}
}

func TestBridgeStartupTimeoutAndRedirectCodes(t *testing.T) {
	// Timeout
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()

	_, _, err := Start(context.Background(), []ServerConfig{{
		Name:     "slow",
		Enabled:  true,
		URL:      slow.URL,
		Required: true,
		Timeout:  150 * time.Millisecond,
	}})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.UpstreamTimeout {
		t.Fatalf("expected UpstreamTimeout, got %v (code=%q ok=%v)", err, code, ok)
	}

	// Redirect blocked
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer redir.Close()

	_, _, err = Start(context.Background(), []ServerConfig{{
		Name:           "redir",
		Enabled:        true,
		URL:            redir.URL,
		Required:       true,
		AllowRedirects: false,
		Timeout:        2 * time.Second,
	}})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.RedirectBlocked {
		t.Fatalf("expected RedirectBlocked, got %v (code=%q ok=%v)", err, code, ok)
	}
}

func TestBridgeConcurrentCallAndCloseRace(t *testing.T) {
	ts := newMockMCPServer(t, nil, nil)
	defer ts.Close()

	b, _, err := Start(context.Background(), []ServerConfig{{
		Name:          "race",
		Enabled:       true,
		URL:           ts.URL,
		MaxConcurrent: 4,
		Timeout:       5 * time.Second,
	}})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = b.CallTool(context.Background(), "race", "ping", map[string]any{})
		}()
	}
	time.Sleep(5 * time.Millisecond)
	if err := b.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	// Second Close must be idempotent.
	if err := b.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	wg.Wait()
}

func TestBoundedReadCloserExactAndOverflow(t *testing.T) {
	// Exact limit succeeds cleanly.
	rExact := &boundedReadCloser{rc: io.NopCloser(strings.NewReader("12345")), limit: 5}
	got, err := io.ReadAll(rExact)
	if err != nil {
		t.Fatalf("expected exact-limit read to succeed, got: %v", err)
	}
	if string(got) != "12345" {
		t.Fatalf("expected %q, got %q", "12345", string(got))
	}

	// Limit+1 returns ResponseTooLarge without delivering the overflow byte.
	rOver := &boundedReadCloser{rc: io.NopCloser(strings.NewReader("123456")), limit: 5}
	buf := make([]byte, 16)
	var delivered []byte
	var gotErr error
	for {
		n, err := rOver.Read(buf)
		delivered = append(delivered, buf[:n]...)
		if err != nil {
			gotErr = err
			break
		}
	}
	if code, ok := errcode.CodeOf(gotErr); !ok || code != errcode.ResponseTooLarge {
		t.Fatalf("expected ResponseTooLarge, got %v", gotErr)
	}
	if len(delivered) != 5 {
		t.Fatalf("expected at most 5 bytes delivered before error, got %d (%q)", len(delivered), string(delivered))
	}
}

func TestBridgeCloseTimeoutOnStalledDelete(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "stall-del", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{Name: "ping", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
			return
		}
		mcpHandler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	b, _, err := Start(context.Background(), []ServerConfig{{
		Name:    "stall",
		Enabled: true,
		URL:     ts.URL,
		Timeout: 200 * time.Millisecond,
	}})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	start := time.Now()
	_ = b.Close()
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("Close hung for %s despite 200ms client timeout", elapsed)
	}
}

func TestBridgeConcurrentCloseWaitsForCompletion(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := mcp.NewServer(&mcp.Implementation{Name: "slow-call", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{Name: "slow", InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return &mcp.CallToolResult{}, nil
		})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	defer ts.Close()

	b, _, err := Start(context.Background(), []ServerConfig{{
		Name:    "cclose",
		Enabled: true,
		URL:     ts.URL,
		Timeout: 5 * time.Second,
	}})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		_, _ = b.CallTool(context.Background(), "cclose", "slow", map[string]any{})
	}()
	<-started

	var wg sync.WaitGroup
	var mu sync.Mutex
	errs := make([]error, 0, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := b.Close()
			mu.Lock()
			errs = append(errs, e)
			mu.Unlock()
		}()
	}
	close(release)
	wg.Wait()
	<-callDone
	if len(errs) != 2 || errs[0] != errs[1] {
		t.Fatalf("expected identical close errors across concurrent callers, got %v", errs)
	}
}

func TestBridgeCloseContextDeadlineAndConcurrent(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var relOnce sync.Once
	doRelease := func() { relOnce.Do(func() { close(release) }) }
	defer doRelease()

	msrv := mcp.NewServer(&mcp.Implementation{Name: "hold-srv", Version: "1.0.0"}, nil)
	msrv.AddTool(&mcp.Tool{
		Name:        "hold",
		Description: "hold",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return msrv }, &mcp.StreamableHTTPOptions{Stateless: true})
	srv := httptest.NewServer(handler)
	t.Cleanup(func() {
		doRelease()
		srv.Close()
	})

	b, _, err := Start(context.Background(), []ServerConfig{
		{Name: "slow", Enabled: true, URL: srv.URL, Required: true, Timeout: 5 * time.Second, MaxConcurrent: 2},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		_, _ = b.CallTool(context.Background(), "slow", "hold", map[string]any{})
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("CallTool did not start")
	}

	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			errs <- b.CloseContext(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for cerr := range errs {
		if cerr != nil {
			t.Fatalf("concurrent CloseContext returned unexpected error: %v", cerr)
		}
	}
	<-callDone
	doRelease()

	// Calling CloseContext after teardown completes must return nil immediately even with a canceled ctx.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.CloseContext(canceledCtx); err != nil {
		t.Fatalf("expected nil from CloseContext after completed teardown, got %v", err)
	}

	t.Run("deadline_expired_on_stalled_delete", func(t *testing.T) {
		delStarted := make(chan struct{})
		var delStartOnce sync.Once
		markDelStarted := func() { delStartOnce.Do(func() { close(delStarted) }) }
		delRelease := make(chan struct{})
		var delOnce sync.Once
		doDelRelease := func() { delOnce.Do(func() { close(delRelease) }) }
		defer doDelRelease()

		stallSrv := mcp.NewServer(&mcp.Implementation{Name: "stall-del-ctx", Version: "1.0.0"}, nil)
		stallSrv.AddTool(&mcp.Tool{Name: "ping", InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{}, nil
			})
		mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return stallSrv }, nil)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				markDelStarted()
				select {
				case <-delRelease:
				case <-r.Context().Done():
				}
				return
			}
			mcpHandler.ServeHTTP(w, r)
		}))
		t.Cleanup(func() {
			doDelRelease()
			ts.Close()
		})

		sb, _, err := Start(context.Background(), []ServerConfig{
			{Name: "stall", Enabled: true, URL: ts.URL, Timeout: 2 * time.Second},
		})
		if err != nil {
			t.Fatalf("Start failed: %v", err)
		}

		// Start teardown leader with a generous timeout and confirm DELETE is stalled first.
		leaderCtx, leaderCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer leaderCancel()
		leaderErr := make(chan error, 1)
		go func() {
			leaderErr <- sb.CloseContext(leaderCtx)
		}()

		select {
		case <-delStarted:
		case err := <-leaderErr:
			t.Fatalf("leader CloseContext returned %v before DELETE handler entered stall", err)
		case <-time.After(2 * time.Second):
			t.Fatal("DELETE handler did not start")
		}

		shortCtx, shortCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer shortCancel()
		if err := sb.CloseContext(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded while DELETE is stalled, got %v", err)
		}

		doDelRelease()
		select {
		case err := <-leaderErr:
			if err != nil {
				t.Fatalf("leader CloseContext returned unexpected error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("leader CloseContext did not finish after releasing DELETE")
		}
		followCtx, followCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer followCancel()
		if err := sb.CloseContext(followCtx); err != nil {
			t.Fatalf("expected nil from follow-up CloseContext after teardown, got %v", err)
		}
	})
}

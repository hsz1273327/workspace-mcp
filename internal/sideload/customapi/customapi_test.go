package customapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func boolPtr(v bool) *bool { return &v }

func TestInvokeSuccessSchemasAndEncodings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/items/42":
			if r.Header.Get("Authorization") != "Bearer secret-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("missing auth"))
				return
			}
			if r.Header.Get("X-Request-Id") != "req-static" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"id":42,"q":"` + r.URL.Query().Get("tag") + `","big":9007199254740993}`))
		case "/v1/items":
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(raw)
		case "/v1/text":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("hello world"))
		case "/v1/bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0xff, 0x00, 0xfe, 0x01})
		case "/v1/notfound":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"missing"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	mod, err := NewModule(Options{
		Tools: []config.CustomAPIToolConfig{
			{
				ToolName:        "catalog_api",
				URL:             srv.URL + "/v1",
				Description:     "Internal catalog API",
				Timeout:         config.Duration{Duration: 5 * time.Second},
				MaxRequestBytes: 1024,
				MaxConcurrent:   4,
				Endpoints: []config.CustomAPIEndpointConfig{
					{
						Name:           "get_item",
						Path:           "/items/{id}",
						Method:         "GET",
						Headers:        map[string]string{"X-Request-Id": "req-static"},
						HeadersEnv:     map[string]string{"Authorization": "TEST_API_AUTH"},
						PathSchema:     json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","pattern":"^[0-9]+$"}},"required":["id"],"additionalProperties":false}`),
						QuerySchema:    json.RawMessage(`{"type":"object","properties":{"tag":{"type":"string"},"limit":{"type":"integer","minimum":1}},"additionalProperties":false}`),
						ResponseSchema: json.RawMessage(`{"type":"object","required":["must_not_be_enforced_at_runtime"]}`),
					},
					{
						Name:       "create_item",
						Path:       "/items",
						Method:     "POST",
						BodySchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","minLength":1},"count":{"type":"integer"}},"required":["name"]}`),
					},
					{Name: "get_text", Path: "/text", Method: "GET"},
					{Name: "get_bin", Path: "/bin", Method: "GET"},
					{Name: "get_404", Path: "/notfound", Method: "GET"},
				},
			},
			{
				ToolName: "disabled_api",
				Enabled:  boolPtr(false),
				URL:      srv.URL,
				Endpoints: []config.CustomAPIEndpointConfig{
					{Name: "ping", Path: "/ping", Method: "GET"},
				},
			},
		},
		EnvLookup: func(k string) (string, bool) {
			if k == "TEST_API_AUTH" {
				return "Bearer secret-tok", true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	defer func() { _ = mod.Close(context.Background()) }()

	// Disabled tool must be excluded; catalog_api has POST so AllReadOnly is false.
	tools := mod.Tools()
	if len(tools) != 1 || tools[0].Name != "catalog_api" || tools[0].AllReadOnly {
		t.Fatalf("unexpected compiled tools metadata: %+v", tools)
	}

	// 1. JSON GET with path/query schema validation + lossless json.Number decoding.
	out, err := mod.Invoke(context.Background(), "catalog_api", InvokeInput{
		Endpoint:   "get_item",
		PathParams: map[string]string{"id": "42"},
		Query:      map[string]any{"tag": "alpha", "limit": json.Number("10")},
	})
	if err != nil {
		t.Fatalf("get_item failed: %v", err)
	}
	if out.StatusCode != 200 || out.Encoding != "json" {
		t.Fatalf("unexpected get_item output: %+v", out)
	}
	bodyMap, ok := out.Body.(map[string]any)
	if !ok || bodyMap["q"] != "alpha" || bodyMap["big"] != json.Number("9007199254740993") {
		t.Fatalf("unexpected JSON body: %#v", out.Body)
	}

	// 2. POST body schema validation + large integer pass-through.
	out, err = mod.Invoke(context.Background(), "catalog_api", InvokeInput{
		Endpoint: "create_item",
		Body:     map[string]any{"name": "widget", "count": json.Number("9007199254740993")},
	})
	if err != nil {
		t.Fatalf("create_item failed: %v", err)
	}
	if out.StatusCode != 201 || out.Encoding != "json" {
		t.Fatalf("unexpected create_item output: %+v", out)
	}

	// 3. Text response.
	out, err = mod.Invoke(context.Background(), "catalog_api", InvokeInput{Endpoint: "get_text"})
	if err != nil || out.Encoding != "text" || out.Body != "hello world" {
		t.Fatalf("unexpected text output: %+v, err=%v", out, err)
	}

	// 4. Binary response encoded as base64.
	out, err = mod.Invoke(context.Background(), "catalog_api", InvokeInput{Endpoint: "get_bin"})
	if err != nil || out.Encoding != "base64" {
		t.Fatalf("unexpected binary output: %+v, err=%v", out, err)
	}
	decoded, err := base64.StdEncoding.DecodeString(out.Body.(string))
	if err != nil || len(decoded) != 4 || decoded[0] != 0xff {
		t.Fatalf("unexpected base64 payload: %x, err=%v", decoded, err)
	}

	// 5. Upstream 404 is returned as structured output, NOT an error.
	out, err = mod.Invoke(context.Background(), "catalog_api", InvokeInput{Endpoint: "get_404"})
	if err != nil || out.StatusCode != 404 || out.Encoding != "json" {
		t.Fatalf("expected structured 404 output, got %+v, err=%v", out, err)
	}

	// 6. Schema validation failures -> errcode.InvalidParams.
	for _, tc := range []struct {
		name string
		in   InvokeInput
	}{
		{"missing_endpoint_multi", InvokeInput{}},
		{"unknown_endpoint", InvokeInput{Endpoint: "nope"}},
		{"get_with_body", InvokeInput{Endpoint: "get_text", Body: map[string]any{"x": 1}}},
		{"bad_path_schema", InvokeInput{Endpoint: "get_item", PathParams: map[string]string{"id": "abc"}}},
		{"bad_query_schema", InvokeInput{Endpoint: "get_item", PathParams: map[string]string{"id": "1"}, Query: map[string]any{"limit": json.Number("0")}}},
		{"bad_body_schema", InvokeInput{Endpoint: "create_item", Body: map[string]any{"name": ""}}},
		{"nested_query_object", InvokeInput{Endpoint: "get_text", Query: map[string]any{"bad": map[string]any{"a": 1}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mod.Invoke(context.Background(), "catalog_api", tc.in)
			if code, ok := errcode.CodeOf(err); !ok || code != errcode.InvalidParams {
				t.Fatalf("expected invalid_params, got %v (code=%q)", err, code)
			}
		})
	}
}

func TestSecurityGuardrailsSSRFSecretRedirectTimeoutSizeCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/slow":
			select {
			case <-time.After(500 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(make([]byte, 2048))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	// 1. Missing secret env -> fail-closed missing_secret_env.
	modMissingEnv, err := NewModule(Options{
		Tools: []config.CustomAPIToolConfig{{
			ToolName: "sec_api",
			URL:      srv.URL,
			Timeout:  config.Duration{Duration: 2 * time.Second},
			Endpoints: []config.CustomAPIEndpointConfig{{
				Name:       "secret",
				Path:       "/ok",
				Method:     "GET",
				HeadersEnv: map[string]string{"Authorization": "MISSING_TOKEN_ENV"},
			}},
		}},
		EnvLookup: func(string) (string, bool) { return "", false },
	})
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	if _, err := modMissingEnv.Invoke(context.Background(), "sec_api", InvokeInput{}); err == nil {
		t.Fatalf("expected missing_secret_env error")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.MissingSecretEnv {
		t.Fatalf("expected missing_secret_env, got %v", err)
	}

	// 2. Redirect blocked, timeout, response too large.
	modCaps, err := NewModule(Options{
		Tools: []config.CustomAPIToolConfig{{
			ToolName:         "cap_api",
			URL:              srv.URL,
			Timeout:          config.Duration{Duration: 80 * time.Millisecond},
			MaxResponseBytes: 512,
			AllowRedirects:   false,
			Endpoints: []config.CustomAPIEndpointConfig{
				{Name: "redir", Path: "/redirect", Method: "GET"},
				{Name: "slow", Path: "/slow", Method: "GET"},
				{Name: "big", Path: "/big", Method: "GET"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	if _, err := modCaps.Invoke(context.Background(), "cap_api", InvokeInput{Endpoint: "redir"}); err == nil {
		t.Fatalf("expected redirect_blocked")
	} else if code, _ := errcode.CodeOf(err); code != errcode.RedirectBlocked {
		t.Fatalf("expected redirect_blocked, got %v", err)
	}
	if _, err := modCaps.Invoke(context.Background(), "cap_api", InvokeInput{Endpoint: "slow"}); err == nil {
		t.Fatalf("expected upstream_timeout")
	} else if code, _ := errcode.CodeOf(err); code != errcode.UpstreamTimeout {
		t.Fatalf("expected upstream_timeout, got %v", err)
	}
	if _, err := modCaps.Invoke(context.Background(), "cap_api", InvokeInput{Endpoint: "big"}); err == nil {
		t.Fatalf("expected response_too_large")
	} else if code, _ := errcode.CodeOf(err); code != errcode.ResponseTooLarge {
		t.Fatalf("expected response_too_large, got %v", err)
	}

	// 3. SSRF: public HTTPS host resolving to cloud metadata IP 169.254.169.254 is blocked.
	modSSRF, err := NewModule(Options{
		Tools: []config.CustomAPIToolConfig{{
			ToolName: "ssrf_api",
			URL:      "https://api.example.com",
			Timeout:  config.Duration{Duration: 2 * time.Second},
			Endpoints: []config.CustomAPIEndpointConfig{
				{Name: "ping", Path: "/ping", Method: "GET"},
			},
		}},
		ResolveIPs: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewModule ssrf: %v", err)
	}
	if _, err := modSSRF.Invoke(context.Background(), "ssrf_api", InvokeInput{}); err == nil {
		t.Fatalf("expected SSRF metadata IP to be blocked")
	} else if code, _ := errcode.CodeOf(err); code != errcode.UpstreamUnreachable {
		t.Fatalf("expected upstream_unreachable for blocked metadata IP, got %v", err)
	}
}

func TestConcurrencyShutdownAndClientCancelAttribution(t *testing.T) {
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-release:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("done"))
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	var globalCount atomic.Int32
	mod, err := NewModule(Options{
		Tools: []config.CustomAPIToolConfig{{
			ToolName:      "conc_api",
			URL:           srv.URL,
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 1,
			Endpoints: []config.CustomAPIEndpointConfig{
				{Name: "hold", Path: "/hold", Method: "GET"},
			},
		}},
		AcquireSyncSlot: func() (func(), error) {
			globalCount.Add(1)
			return func() { globalCount.Add(-1) }, nil
		},
	})
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}

	// Start 1st call occupying MaxConcurrent=1.
	var wg sync.WaitGroup
	wg.Add(1)
	firstErr := make(chan error, 1)
	go func() {
		defer wg.Done()
		_, err := mod.Invoke(context.Background(), "conc_api", InvokeInput{})
		firstErr <- err
	}()
	<-started

	// 2nd concurrent call must fail immediately with QueueFull.
	if _, err := mod.Invoke(context.Background(), "conc_api", InvokeInput{}); err == nil {
		t.Fatalf("expected QueueFull when max_concurrent=1 is saturated")
	} else if code, _ := errcode.CodeOf(err); code != errcode.QueueFull {
		t.Fatalf("expected QueueFull, got %v", err)
	}

	// CancelActive (Shutdown Phase 2) must abort the 1st in-flight call as ServerShuttingDown.
	mod.CancelActive()
	if err := <-firstErr; err == nil {
		t.Fatalf("expected in-flight call to abort on CancelActive")
	} else if code, _ := errcode.CodeOf(err); code != errcode.ServerShuttingDown {
		t.Fatalf("expected ServerShuttingDown on CancelActive, got %v", err)
	}
	wg.Wait()
	if globalCount.Load() != 0 {
		t.Fatalf("expected global sync slot to be released, got %d", globalCount.Load())
	}

	// StopAccepting rejects subsequent calls immediately.
	if _, err := mod.Invoke(context.Background(), "conc_api", InvokeInput{}); err == nil {
		t.Fatalf("expected ServerShuttingDown after StopAccepting/CancelActive")
	} else if code, _ := errcode.CodeOf(err); code != errcode.ServerShuttingDown {
		t.Fatalf("expected ServerShuttingDown, got %v", err)
	}

	// Client-side reqCtx cancellation must return context.Canceled, NEVER ServerShuttingDown.
	mod2, err := NewModule(Options{
		Tools: []config.CustomAPIToolConfig{{
			ToolName: "cancel_api",
			URL:      srv.URL,
			Timeout:  config.Duration{Duration: 5 * time.Second},
			Endpoints: []config.CustomAPIEndpointConfig{
				{Name: "hold", Path: "/hold", Method: "GET"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("NewModule mod2: %v", err)
	}
	defer func() { _ = mod2.Close(context.Background()) }()

	reqCtx, cancelReq := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := mod2.Invoke(reqCtx, "cancel_api", InvokeInput{})
		errCh <- err
	}()
	<-started
	cancelReq()

	err = <-errCh
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for client cancel, got %v", err)
	}
	if code, ok := errcode.CodeOf(err); ok {
		t.Fatalf("client cancel must not be wrapped as errcode (%q): %v", code, err)
	}
	close(release)
}

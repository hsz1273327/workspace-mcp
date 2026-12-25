package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func TestMergeCancelContextAttribution(t *testing.T) {
	reqCtx, reqCancel := context.WithCancel(context.Background())
	modCtx, modCancel := context.WithCancel(context.Background())
	defer reqCancel()

	merged, cleanup, src := MergeCancelContext(reqCtx, modCtx)
	defer cleanup()
	modCancel()
	<-merged.Done()
	if got := src(); got != CancelShutdown {
		t.Fatalf("expected CancelShutdown, got %v", got)
	}

	reqCtx2, reqCancel2 := context.WithCancel(context.Background())
	modCtx2, modCancel2 := context.WithCancel(context.Background())
	defer modCancel2()
	merged2, cleanup2, src2 := MergeCancelContext(reqCtx2, modCtx2)
	defer cleanup2()
	reqCancel2()
	<-merged2.Done()
	if got := src2(); got != CancelClient {
		t.Fatalf("expected CancelClient, got %v", got)
	}
}

func TestClientRedirectBlockedAndGzipBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/redirect":
			http.Redirect(w, r, "/api/ok", http.StatusFound)
		case "/api/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(`{"ok":true}`))
			_ = gz.Close()
		case "/api/bad-enc":
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("raw"))
		case "/api/big":
			_, _ = w.Write(bytes.Repeat([]byte("a"), 2048))
		case "/api/404":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"err":"not found"}`))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		BaseURL:          srv.URL + "/api",
		Timeout:          5 * time.Second,
		MaxResponseBytes: 1024,
		AllowRedirects:   false,
	})
	if err != nil {
		t.Fatalf("NewClient error = %v", err)
	}

	if _, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/redirect"}); err == nil {
		t.Fatalf("expected redirect blocked error")
	} else if code, _ := errcode.CodeOf(err); code != errcode.RedirectBlocked {
		t.Fatalf("got code %q, want %q", code, errcode.RedirectBlocked)
	}

	resp, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/gzip"})
	if err != nil || string(resp.Body) != `{"ok":true}` {
		t.Fatalf("gzip response = (%q, %v)", string(resp.Body), err)
	}

	if _, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/bad-enc"}); err == nil {
		t.Fatalf("expected unsupported encoding error")
	} else if code, _ := errcode.CodeOf(err); code != errcode.UnsupportedContentEncoding {
		t.Fatalf("got code %q, want %q", code, errcode.UnsupportedContentEncoding)
	}

	if _, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/big"}); err == nil {
		t.Fatalf("expected response_too_large error")
	} else if code, _ := errcode.CodeOf(err); code != errcode.ResponseTooLarge {
		t.Fatalf("got code %q, want %q", code, errcode.ResponseTooLarge)
	}

	resp404, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/404"})
	if err != nil || resp404.StatusCode != 404 {
		t.Fatalf("4xx should return normal Response, got (%+v, %v)", resp404, err)
	}
}

func TestDNSRebindingAndSecretRedaction(t *testing.T) {
	c, err := NewClient(ClientConfig{
		BaseURL:         "https://public.example.com/api",
		AllowPrivateDNS: false,
		ResolveIPs: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		EnvLookup: func(k string) (string, bool) {
			if k == "API_TOKEN" {
				return "super-secret-token-xyz", true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatalf("NewClient error = %v", err)
	}

	_, err = c.Do(context.Background(), context.Background(), Request{
		Method:       "GET",
		EndpointPath: "/status",
		HeadersEnv:   map[string]string{"Authorization": "API_TOKEN"},
	})
	if err == nil {
		t.Fatalf("expected DNS rebinding blocked error")
	}
	if code, _ := errcode.CodeOf(err); code != errcode.UpstreamUnreachable {
		t.Fatalf("got code %q, want %q", code, errcode.UpstreamUnreachable)
	}
	if strings.Contains(err.Error(), "super-secret-token-xyz") {
		t.Fatalf("secret leaked in error: %v", err)
	}

	// Pre-cancelled moduleCtx must map to server_shutting_down, not context.Canceled
	modCtx, modCancel := context.WithCancel(context.Background())
	modCancel()
	_, err = c.Do(context.Background(), modCtx, Request{Method: "GET", EndpointPath: "/status"})
	if code, _ := errcode.CodeOf(err); code != errcode.ServerShuttingDown {
		t.Fatalf("got code %q, want %q", code, errcode.ServerShuttingDown)
	}

	// Pre-cancelled reqCtx must return context.Canceled directly
	reqCtx, reqCancel := context.WithCancel(context.Background())
	reqCancel()
	_, err = c.Do(reqCtx, context.Background(), Request{Method: "GET", EndpointPath: "/status"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

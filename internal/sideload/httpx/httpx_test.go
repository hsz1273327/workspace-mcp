package httpx

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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

func TestDeflateZlibAndGzipBoundaryAndBodyReadCancel(t *testing.T) {
	stallCh := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/deflate":
			w.Header().Set("Content-Encoding", "deflate")
			zw := zlib.NewWriter(w)
			_, _ = zw.Write([]byte("zlib-ok"))
			_ = zw.Close()
		case "/api/gzip-exact":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			// 32-byte random-ish payload with gzip framing overhead > 32 bytes
			_, _ = gz.Write([]byte("0123456789abcdef0123456789abcdef"))
			_ = gz.Close()
		case "/api/redirect-userinfo":
			w.Header().Set("Location", "http://user:pass@"+r.Host+"/api/ok")
			w.WriteHeader(http.StatusFound)
		case "/api/stall-body":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("head"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-stallCh
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer func() {
		close(stallCh)
		srv.Close()
	}()

	c, err := NewClient(ClientConfig{
		BaseURL:          srv.URL + "/api",
		Timeout:          2 * time.Second,
		MaxResponseBytes: 32,
		AllowRedirects:   true,
	})
	if err != nil {
		t.Fatalf("NewClient error = %v", err)
	}

	// RFC 9110 zlib deflate succeeds
	resp, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/deflate"})
	if err != nil || string(resp.Body) != "zlib-ok" {
		t.Fatalf("deflate zlib = (%q, %v)", string(resp.Body), err)
	}

	// Exact maxBytes decompressed payload succeeds even though compressed framing exceeds 32 bytes
	resp, err = c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/gzip-exact"})
	if err != nil || len(resp.Body) != 32 {
		t.Fatalf("gzip exact boundary = (%d bytes, %v)", len(resp.Body), err)
	}

	// Redirect with userinfo must be rejected
	if _, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/redirect-userinfo"}); err == nil {
		t.Fatalf("expected userinfo redirect blocked")
	} else if code, _ := errcode.CodeOf(err); code != errcode.RedirectBlocked {
		t.Fatalf("got code %q, want %q", code, errcode.RedirectBlocked)
	}

	// Shutdown cancellation during body read must return server_shutting_down
	modCtx, modCancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		modCancel()
	}()
	_, err = c.Do(context.Background(), modCtx, Request{Method: "GET", EndpointPath: "/stall-body"})
	if code, _ := errcode.CodeOf(err); code != errcode.ServerShuttingDown {
		t.Fatalf("body-read shutdown got code %q (err=%v), want %q", code, err, errcode.ServerShuttingDown)
	}

	// net.Error timeout classification
	if !isTimeoutErr(&net.DNSError{IsTimeout: true}, nil) {
		t.Fatalf("expected net.Error timeout to be classified as timeout")
	}
}

func TestRawDeflateHeadGzipAndSimultaneousCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/raw-deflate":
			w.Header().Set("Content-Encoding", "deflate")
			fw, _ := flate.NewWriter(w, flate.DefaultCompression)
			_, _ = fw.Write(bytes.Repeat([]byte("raw-deflate-payload-"), 200))
			_ = fw.Close()
		case "/api/head-gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		BaseURL:          srv.URL + "/api",
		Timeout:          2 * time.Second,
		MaxResponseBytes: 8192,
	})
	if err != nil {
		t.Fatalf("NewClient error = %v", err)
	}

	resp, err := c.Do(context.Background(), context.Background(), Request{Method: "GET", EndpointPath: "/raw-deflate"})
	if err != nil {
		t.Fatalf("raw deflate error = %v", err)
	}
	want := bytes.Repeat([]byte("raw-deflate-payload-"), 200)
	if !bytes.Equal(resp.Body, want) {
		t.Fatalf("raw deflate body mismatch: got %d bytes, want %d bytes", len(resp.Body), len(want))
	}

	headResp, err := c.Do(context.Background(), context.Background(), Request{Method: "HEAD", EndpointPath: "/head-gzip"})
	if err != nil || headResp.StatusCode != 200 || len(headResp.Body) != 0 {
		t.Fatalf("HEAD+gzip = (%+v, %v)", headResp, err)
	}

	// Simultaneous reqCtx + moduleCtx cancellation must still attribute CancelShutdown
	reqCtx, reqCancel := context.WithCancel(context.Background())
	modCtx, modCancel := context.WithCancel(context.Background())
	_, cleanup, src := MergeCancelContext(reqCtx, modCtx)
	defer cleanup()
	reqCancel()
	modCancel()
	if got := src(); got != CancelShutdown {
		t.Fatalf("simultaneous cancel got %v, want CancelShutdown", got)
	}
}

func TestClassifyBodyErrorDoesNotDuplicateCodePrefix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 256))
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:          srv.URL,
		Timeout:          5 * time.Second,
		MaxResponseBytes: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Do(context.Background(), context.Background(), Request{
		Method: http.MethodGet,
	})
	var ce *errcode.Error
	if !errors.As(err, &ce) {
		t.Fatalf("expected *errcode.Error, got %T (%v)", err, err)
	}
	if ce.Code != errcode.ResponseTooLarge {
		t.Fatalf("expected %s, got %s", errcode.ResponseTooLarge, ce.Code)
	}
	if strings.HasPrefix(ce.Message, string(ce.Code)+":") {
		t.Fatalf("error message duplicated code prefix: %q", ce.Message)
	}
}

func TestPrepareHeadersAccountsDefaultAcceptEncodingAtLimit(t *testing.T) {
	client, err := NewClient(ClientConfig{
		BaseURL:   "http://127.0.0.1:8080",
		Timeout:   5 * time.Second,
		EnvLookup: func(string) (string, bool) { return "v", true },
	})
	if err != nil {
		t.Fatal(err)
	}
	hdrsEnv := make(map[string]string, MaxHeaderCount)
	for i := 0; i < MaxHeaderCount; i++ {
		hdrsEnv[fmt.Sprintf("X-Custom-%d", i)] = fmt.Sprintf("ENV_%d", i)
	}
	// 32 user headers without Accept-Encoding would become 33 after adding default Accept-Encoding.
	if _, _, err := client.prepareHeaders(Request{HeadersEnv: hdrsEnv}); err == nil {
		t.Fatalf("expected error when 32 user headers + default Accept-Encoding exceeds MaxHeaderCount")
	}
	// 31 user headers + default Accept-Encoding equals exactly MaxHeaderCount and succeeds.
	delete(hdrsEnv, "X-Custom-0")
	if got, _, err := client.prepareHeaders(Request{HeadersEnv: hdrsEnv}); err != nil {
		t.Fatalf("expected %d user headers + default Accept-Encoding to pass, got %v", MaxHeaderCount-1, err)
	} else if len(got) != MaxHeaderCount {
		t.Fatalf("expected %d headers, got %d", MaxHeaderCount, len(got))
	}
}

func TestCheckRedirectRejectsOversizedQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bigQuery := strings.Repeat("a", MaxQueryBytes+10)
		http.Redirect(w, r, "/api/next?q="+bigQuery, http.StatusFound)
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:        srv.URL + "/api",
		AllowRedirects: true,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Do(context.Background(), context.Background(), Request{Method: http.MethodGet})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.RedirectBlocked {
		t.Fatalf("expected redirect_blocked for oversized redirect query, got %v", err)
	}
}

func TestRawDeflateStartingWithValidZlibHeaderBytes(t *testing.T) {
	payload := []byte("raw-deflate-looks-like-zlib!!") // 29 bytes (0x1d)
	// First two bytes 0x08, 0x1d satisfy RFC 1950 zlib header check ((0x08<<8|0x1d)%31 == 0)
	// while forming a valid RFC 1951 raw deflate stored block of length 29.
	var stream []byte
	stream = append(stream, 0x08, 0x1d, 0x00, 0xe2, 0xff)
	stream = append(stream, payload...)
	stream = append(stream, 0x01, 0x00, 0x00, 0xff, 0xff)

	got, err := readBoundedResponse(bytes.NewReader(stream), "deflate", 1024)
	if err != nil {
		t.Fatalf("readBoundedResponse(raw deflate with zlib-like prefix) error = %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", string(got), string(payload))
	}
}

func TestReadUpToMaxInt64DoesNotOverflow(t *testing.T) {
	got, err := readBoundedResponse(strings.NewReader("hello-maxint64"), "", math.MaxInt64)
	if err != nil {
		t.Fatalf("readBoundedResponse(math.MaxInt64) error = %v", err)
	}
	if string(got) != "hello-maxint64" {
		t.Fatalf("got %q, want %q", string(got), "hello-maxint64")
	}
}

func TestSameOriginNormalizedPortAndIPv6(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if !sameOrigin(mustURL("https://api.example.com/v1"), mustURL("https://API.EXAMPLE.COM:443/v1/next")) {
		t.Fatalf("expected explicit :443 to match implicit https default port")
	}
	if !sameOrigin(mustURL("http://[0:0:0:0:0:0:0:1]:80/api"), mustURL("http://[::1]/api/next")) {
		t.Fatalf("expected alternate IPv6 textual form and explicit :80 to match")
	}
	if sameOrigin(mustURL("https://api.example.com/v1"), mustURL("https://api.example.com:8443/v1")) {
		t.Fatalf("expected different port to be rejected as cross-origin")
	}
}

func TestGzipMidStreamTransportTruncationReturnsUpstreamUnreachable(t *testing.T) {
	var validBuf bytes.Buffer
	gw := gzip.NewWriter(&validBuf)
	_, _ = gw.Write([]byte(strings.Repeat("compressible-payload-", 40)))
	_ = gw.Close()
	fullGzip := validBuf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/corrupt" {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fullGzip[:len(fullGzip)/2])
			return
		}
		// Truncate mid-stream over raw TCP so resp.Body.Read returns io.ErrUnexpectedEOF.
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Errorf("ResponseWriter does not support Hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(fullGzip))
		_, _ = rw.Write(fullGzip[:12])
		_ = rw.Flush()
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL: srv.URL,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Do(context.Background(), context.Background(), Request{Method: http.MethodGet, EndpointPath: "/truncated"})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.UpstreamUnreachable {
		t.Fatalf("expected upstream_unreachable for mid-stream truncated gzip body, got %v", err)
	}

	_, err = client.Do(context.Background(), context.Background(), Request{Method: http.MethodGet, EndpointPath: "/corrupt"})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.UpstreamDecompressionFailed {
		t.Fatalf("expected upstream_decompression_failed for corrupt complete gzip payload, got %v", err)
	}
}

func TestDialerRejectsDNSResolvedSiteLocalAndTeredo(t *testing.T) {
	for _, rawIP := range []string{"fec0::1", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"} {
		addr := netip.MustParseAddr(rawIP)
		client, err := NewClient(ClientConfig{
			BaseURL: "https://api.example.com",
			Timeout: 5 * time.Second,
			ResolveIPs: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{addr}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewClient error = %v", err)
		}
		_, err = client.Do(context.Background(), context.Background(), Request{Method: http.MethodGet})
		if code, ok := errcode.CodeOf(err); !ok || code != errcode.UpstreamUnreachable || !strings.Contains(err.Error(), "blocked") {
			t.Fatalf("expected upstream_unreachable (blocked) for DNS-resolved %s, got %v", rawIP, err)
		}
	}
}

func TestDeflateRejectsCorruptZlibAdler32WithoutRawFallback(t *testing.T) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write([]byte("integrity-protected-zlib-payload"))
	_ = zw.Close()
	corrupt := append([]byte(nil), buf.Bytes()...)
	// Flip the last byte of the 4-byte Adler-32 trailer.
	corrupt[len(corrupt)-1] ^= 0xff

	_, err := readBoundedResponse(bytes.NewReader(corrupt), "deflate", 1024)
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.UpstreamDecompressionFailed {
		t.Fatalf("expected upstream_decompression_failed for bad zlib Adler-32, got %v", err)
	}
}

func TestCheckRedirectBlocksDoubleEncodedTraversalAndControls(t *testing.T) {
	for _, loc := range []string{
		"/api/%252e%252e/admin",
		"/api/items/%252fsecret",
		"/api/items/bad%0aline",
		"/api/items/bad%00null",
	} {
		loc := loc
		t.Run(loc, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
			}))
			defer srv.Close()

			client, err := NewClient(ClientConfig{
				BaseURL:        srv.URL + "/api",
				AllowRedirects: true,
				Timeout:        5 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Do(context.Background(), context.Background(), Request{Method: http.MethodGet})
			if code, ok := errcode.CodeOf(err); !ok || code != errcode.RedirectBlocked {
				t.Fatalf("expected redirect_blocked for Location %q, got %v", loc, err)
			}
		})
	}
}

func TestRejectsDuplicateContentEncodingHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Encoding", "gzip")
		w.Header().Add("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not-actually-single-gzip"))
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:          srv.URL,
		AllowPrivateDNS:  true,
		MaxResponseBytes: 1024,
		Timeout:          5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient error = %v", err)
	}
	if _, err := client.Do(context.Background(), context.Background(), Request{Method: http.MethodGet}); err == nil {
		t.Fatalf("expected duplicate Content-Encoding headers to be rejected fail-closed")
	}
}

func TestNilClientDoReturnsInvalidParams(t *testing.T) {
	var c *Client
	if _, err := c.Do(context.Background(), context.Background(), Request{Method: http.MethodGet}); err == nil {
		t.Fatalf("expected error on nil Client.Do")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.InvalidParams {
		t.Fatalf("expected invalid_params on nil Client.Do, got %v", err)
	}
}

func TestSameOriginLeadingZeroAndTrailingColonPorts(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if !sameOrigin(mustURL("https://api.example.com:0443/api"), mustURL("https://api.example.com/api/next")) {
		t.Fatalf("expected :0443 and implicit https :443 to be same-origin")
	}
	if !sameOrigin(mustURL("https://api.example.com:443/api"), mustURL("https://api.example.com:0443/api/next")) {
		t.Fatalf("expected :443 and :0443 to be same-origin")
	}
	if sameOrigin(mustURL("https://api.example.com/api"), mustURL("https://api.example.com:/api/next")) {
		t.Fatalf("expected trailing-colon empty port redirect host to be rejected")
	}
}

type testRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f testRoundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRawDeflateStartingWithFDICTStyleZlibHeaderBytes(t *testing.T) {
	// Build a valid raw RFC 1951 deflate stream whose first two bytes are 0x78 0xbb:
	// - 0x78: BFINAL=0, BTYPE=00 (stored block; upper 5 bits ignored by flate)
	// - 0xbb, 0x00: LEN = 187 (little-endian), NLEN = 0xff44 (^187)
	// - (0x78*256 + 0xbb) % 31 == 0 with FDICT bit (0x20) set -> zlib.NewReader returns zlib.ErrDictionary
	payload := bytes.Repeat([]byte("A"), 187)
	var raw bytes.Buffer
	raw.Write([]byte{0x78, 0xbb, 0x00, 0x44, 0xff})
	raw.Write(payload)
	raw.Write([]byte{0x01, 0x00, 0x00, 0xff, 0xff}) // final empty stored block

	got, err := readDeflateBounded(bytes.NewReader(raw.Bytes()), 1024)
	if err != nil {
		t.Fatalf("expected raw deflate with FDICT-like prefix to decode, got: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("decoded payload mismatch: got %d bytes", len(got))
	}

	// Genuine preset-dictionary zlib stream (not valid raw deflate) still fails closed.
	_, err = readDeflateBounded(bytes.NewReader([]byte{0x78, 0xbb, 0x01, 0x02, 0x03, 0x04}), 1024)
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.UpstreamDecompressionFailed {
		t.Fatalf("expected UpstreamDecompressionFailed for preset dict zlib, got: %v", err)
	}
}

func TestBuildHTTPClientNonTransportDefaultTransport(t *testing.T) {
	orig := http.DefaultTransport
	http.DefaultTransport = testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("unused")
	})
	defer func() { http.DefaultTransport = orig }()

	cli, err := NewClient(ClientConfig{BaseURL: "https://example.com"})
	if err != nil {
		t.Fatalf("NewClient with custom http.DefaultTransport failed: %v", err)
	}
	if cli.httpClient == nil || cli.httpClient.Transport == nil {
		t.Fatalf("expected non-nil httpClient and Transport")
	}
}

func TestCheckRedirectMaxHopsBoundary(t *testing.T) {
	var hops int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var step int
		_, _ = fmt.Sscanf(r.URL.Path, "/hop/%d", &step)
		if step < hops {
			http.Redirect(w, r, fmt.Sprintf("/hop/%d", step+1), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, AllowRedirects: true})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Exactly maxRedirectHops (5) redirects must succeed.
	hops = maxRedirectHops
	resp, err := cli.Do(context.Background(), context.Background(), Request{Method: http.MethodGet, EndpointPath: "/hop/0"})
	if err != nil {
		t.Fatalf("expected %d redirects to succeed, got: %v", maxRedirectHops, err)
	}
	if string(resp.Body) != "ok" {
		t.Fatalf("unexpected body: %q", string(resp.Body))
	}

	// maxRedirectHops + 1 (6) redirects must fail.
	hops = maxRedirectHops + 1
	if _, err := cli.Do(context.Background(), context.Background(), Request{Method: http.MethodGet, EndpointPath: "/hop/0"}); err == nil {
		t.Fatalf("expected %d redirects to be rejected", maxRedirectHops+1)
	}
}

func TestBuildHTTPClientIgnoresDefaultTransportDialTLS(t *testing.T) {
	orig := http.DefaultTransport
	custom := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("custom DialTLSContext must never be inherited")
		},
	}
	http.DefaultTransport = custom
	defer func() { http.DefaultTransport = orig }()

	cli, err := NewClient(ClientConfig{BaseURL: "https://example.com"})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	tr, ok := cli.httpClient.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport")
	}
	if tr.DialTLSContext != nil || tr.Proxy != nil {
		t.Fatalf("expected fresh hardened transport with nil DialTLSContext/DialTLS/Proxy")
	}
	if tr.DialContext == nil {
		t.Fatalf("expected safe DialContext to be installed")
	}
}

package mcpbridge

import (
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/netguard"
	"github.com/hsz1273327/workspace-mcp/internal/redact"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/httpx"
)

const defaultMaxResponseBytes = 2 * 1024 * 1024

// bridgeRoundTripper wraps httpx's SSRF-hardened RoundTripper to enforce
// origin/base-path pinning, inject pre-validated static/secret headers, and
// bound response body reads.
type bridgeRoundTripper struct {
	base             http.RoundTripper
	baseURL          *url.URL
	headers          http.Header
	maxResponseBytes int64
}

func newBridgeHTTPClient(cfg ServerConfig) (*http.Client, *httpx.Client, *redact.Redactor, error) {
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponseBytes
	}
	baseURL, err := netguard.ValidateSideloadBaseURL(cfg.URL, cfg.AllowPrivateDNS)
	if err != nil {
		return nil, nil, nil, errcode.Wrap(errcode.InvalidParams, "invalid sideload MCP URL", err)
	}
	hc, err := httpx.NewClient(httpx.ClientConfig{
		BaseURL:          cfg.URL,
		Timeout:          cfg.Timeout,
		MaxResponseBytes: maxResp,
		AllowRedirects:   cfg.AllowRedirects,
		AllowPrivateDNS:  cfg.AllowPrivateDNS,
		EnvLookup:        cfg.EnvLookup,
		ResolveIPs:       cfg.ResolveIPs,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	hdrs, redactor, err := hc.PrepareHeaders(cfg.Headers, cfg.HeadersEnv)
	if err != nil {
		return nil, nil, nil, err
	}
	//Why: httpx sets Accept-Encoding: gzip, deflate for its own decompressor, whereas
	// StreamableClientTransport reads resp.Body directly with DisableCompression=true.
	// Dropping Accept-Encoding keeps downstream responses uncompressed so boundedReadCloser
	// enforces exact byte caps without handing raw gzip bytes to the MCP SDK.
	hdrs.Del("Accept-Encoding")

	stdClient := hc.HTTPClient()
	stdClient.Transport = &bridgeRoundTripper{
		base:             stdClient.Transport,
		baseURL:          baseURL,
		headers:          hdrs,
		maxResponseBytes: maxResp,
	}
	return stdClient, hc, redactor, nil
}

func (rt *bridgeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	//Why: Constrain every outbound request (not only redirects) to the validated
	// origin and base path so the shared httpx transport cannot be steered elsewhere.
	if rt.baseURL != nil && req.URL != nil {
		if !strings.EqualFold(req.URL.Scheme, rt.baseURL.Scheme) || !strings.EqualFold(req.URL.Host, rt.baseURL.Host) {
			return nil, errcode.New(errcode.RedirectBlocked, "outbound MCP request origin mismatch")
		}
		if !netguard.WithinBasePath(rt.baseURL.Path, req.URL.Path) {
			return nil, errcode.New(errcode.RedirectBlocked, "outbound MCP request escapes configured base path")
		}
	}
	cloned := req.Clone(req.Context())
	for k, vals := range rt.headers {
		cloned.Header.Del(k)
		for _, v := range vals {
			cloned.Header.Add(k, v)
		}
	}
	resp, err := rt.base.RoundTrip(cloned)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil && resp.Body != http.NoBody && rt.maxResponseBytes > 0 {
		resp.Body = &boundedReadCloser{
			rc:    resp.Body,
			limit: rt.maxResponseBytes,
		}
	}
	return resp, nil
}

// boundedReadCloser enforces a strict byte cap on response bodies, returning
// errcode.ResponseTooLarge instead of silently truncating payloads.
type boundedReadCloser struct {
	rc    io.ReadCloser
	limit int64
	read  int64
}

func (b *boundedReadCloser) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.read >= b.limit {
		//Why: Probe one byte into a scratch buffer so callers never receive bytes
		// beyond max_response_bytes before observing ResponseTooLarge.
		var probe [1]byte
		const maxZeroReads = 16
		for i := 0; i < maxZeroReads; i++ {
			n, err := b.rc.Read(probe[:])
			if n > 0 {
				return 0, errcode.Newf(errcode.ResponseTooLarge, "upstream MCP response exceeds limit of %d bytes", b.limit)
			}
			if err != nil {
				return 0, err
			}
		}
		return 0, io.ErrNoProgress
	}
	remaining := b.limit - b.read
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := b.rc.Read(p)
	b.read += int64(n)
	return n, err
}

func (b *boundedReadCloser) Close() error {
	return b.rc.Close()
}

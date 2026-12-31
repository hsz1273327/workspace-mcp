package mcpbridge

import (
	"errors"
	"io"
	"net/http"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/redact"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/httpx"
)

const defaultMaxResponseBytes = 2 * 1024 * 1024

// bridgeRoundTripper wraps httpx's SSRF-hardened RoundTripper to inject
// pre-validated static/secret headers and bound response body reads.
type bridgeRoundTripper struct {
	base             http.RoundTripper
	headers          http.Header
	maxResponseBytes int64
}

func newBridgeHTTPClient(cfg ServerConfig) (*http.Client, *redact.Redactor, error) {
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponseBytes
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
		return nil, nil, err
	}
	hdrs, redactor, err := hc.PrepareHeaders(cfg.Headers, cfg.HeadersEnv)
	if err != nil {
		return nil, nil, err
	}
	//Why: httpx sets Accept-Encoding: gzip, deflate for its own decompressor, whereas
	// StreamableClientTransport reads resp.Body directly with DisableCompression=true.
	// Dropping Accept-Encoding keeps downstream responses uncompressed so boundedReadCloser
	// enforces exact byte caps without handing raw gzip bytes to the MCP SDK.
	hdrs.Del("Accept-Encoding")

	stdClient := hc.HTTPClient()
	stdClient.Transport = &bridgeRoundTripper{
		base:             stdClient.Transport,
		headers:          hdrs,
		maxResponseBytes: maxResp,
	}
	return stdClient, redactor, nil
}

func (rt *bridgeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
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
	if b.read > b.limit {
		return 0, errcode.Newf(errcode.ResponseTooLarge, "upstream MCP response exceeds limit of %d bytes", b.limit)
	}
	remaining := b.limit - b.read + 1
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := b.rc.Read(p)
	b.read += int64(n)
	if b.read > b.limit {
		return n, errcode.Newf(errcode.ResponseTooLarge, "upstream MCP response exceeds limit of %d bytes", b.limit)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return n, err
	}
	return n, err
}

func (b *boundedReadCloser) Close() error {
	return b.rc.Close()
}

package httpx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/netguard"
	"github.com/hsz1273327/workspace-mcp/internal/redact"
)

const (
	MaxPathParamsBytes = 4 * 1024
	MaxQueryBytes      = 16 * 1024
	MaxFullURLBytes    = 24 * 1024
	MaxHeaderCount     = 32
	MaxTotalHeaderSize = 16 * 1024
	maxRedirectHops    = 5
)

var errRedirectBlocked = errors.New("redirect blocked by policy")

// ClientConfig configures a sideload outbound HTTP Client.
type ClientConfig struct {
	BaseURL          string
	Timeout          time.Duration
	MaxRequestBytes  int64
	MaxResponseBytes int64
	AllowRedirects   bool
	AllowPrivateDNS  bool
	EnvLookup        func(string) (string, bool)
	// ResolveIPs optionally overrides DNS lookup for deterministic security tests.
	ResolveIPs func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Request describes a single outbound sideload HTTP call.
type Request struct {
	Method       string
	EndpointPath string
	PathParams   map[string]string
	Query        url.Values
	Headers      map[string]string // Static non-secret headers (allowlisted)
	HeadersEnv   map[string]string // Header name -> env var name
	Body         []byte
	ContentType  string
}

// Response captures a completed upstream HTTP response (including 4xx/5xx).
type Response struct {
	StatusCode  int
	ContentType string
	Headers     http.Header
	Body        []byte
}

// Client is a hardened outbound HTTP client pinned to a single sideload BaseURL.
type Client struct {
	baseURL          *url.URL
	timeout          time.Duration
	maxRequestBytes  int64
	maxResponseBytes int64
	allowRedirects   bool
	allowPrivateDNS  bool
	envLookup        func(string) (string, bool)
	resolveIPs       func(ctx context.Context, host string) ([]netip.Addr, error)
	httpClient       *http.Client
}

// NewClient validates cfg and constructs a hardened sideload HTTP Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	base, err := netguard.ValidateSideloadBaseURL(cfg.BaseURL, cfg.AllowPrivateDNS)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, "invalid sideload base URL", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	maxReq := cfg.MaxRequestBytes
	if maxReq <= 0 {
		maxReq = 1 * 1024 * 1024
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = 2 * 1024 * 1024
	}
	envLookup := cfg.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	c := &Client{
		baseURL:          base,
		timeout:          timeout,
		maxRequestBytes:  maxReq,
		maxResponseBytes: maxResp,
		allowRedirects:   cfg.AllowRedirects,
		allowPrivateDNS:  cfg.AllowPrivateDNS,
		envLookup:        envLookup,
		resolveIPs:       cfg.ResolveIPs,
	}
	c.httpClient = c.buildHTTPClient()
	return c, nil
}

// BuildURL constructs the full outbound URL under the client's BaseURL while
// enforcing path-segment fencing and size caps.
func (c *Client) BuildURL(endpointPath string, pathParams map[string]string, queryParams url.Values) (*url.URL, error) {
	if c == nil || c.baseURL == nil {
		return nil, errcode.New(errcode.InvalidParams, "uninitialized httpx client")
	}
	paramBytes := 0
	for k, v := range pathParams {
		paramBytes += len(k) + len(v)
	}
	if paramBytes > MaxPathParamsBytes {
		return nil, errcode.Newf(errcode.InvalidParams, "path_params exceeds %d bytes", MaxPathParamsBytes)
	}
	joined, err := netguard.JoinEndpointPath(c.baseURL, endpointPath, pathParams)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, "invalid endpoint path", err)
	}
	if len(queryParams) > 0 {
		encodedQuery := queryParams.Encode()
		if len(encodedQuery) > MaxQueryBytes {
			return nil, errcode.Newf(errcode.InvalidParams, "query exceeds %d bytes", MaxQueryBytes)
		}
		joined.RawQuery = encodedQuery
	}
	if len(joined.String()) > MaxFullURLBytes {
		return nil, errcode.Newf(errcode.InvalidParams, "full URL exceeds %d bytes", MaxFullURLBytes)
	}
	return joined, nil
}

// Do executes req against the configured sideload target with cancellation
// attribution, per-hop SSRF IP locking, bounded decompression, and redaction.
func (c *Client) Do(reqCtx, moduleCtx context.Context, req Request) (*Response, error) {
	if c == nil || c.baseURL == nil {
		return nil, errcode.New(errcode.InvalidParams, "uninitialized httpx client")
	}
	mergedCtx, cancelMerge, cancelSource := MergeCancelContext(reqCtx, moduleCtx)
	defer cancelMerge()
	if cancelSource() == CancelShutdown {
		return nil, errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if (method == http.MethodGet || method == http.MethodHead) && len(req.Body) > 0 {
		return nil, errcode.Newf(errcode.InvalidParams, "%s request must not include a body", method)
	}
	if int64(len(req.Body)) > c.maxRequestBytes {
		return nil, errcode.Newf(errcode.InvalidParams, "request body exceeds limit of %d bytes", c.maxRequestBytes)
	}

	targetURL, err := c.BuildURL(req.EndpointPath, req.PathParams, req.Query)
	if err != nil {
		return nil, err
	}
	hdrs, redactor, err := c.prepareHeaders(req)
	if err != nil {
		return nil, err
	}

	callCtx, cancelTimeout := context.WithTimeout(mergedCtx, c.timeout)
	defer cancelTimeout()

	var bodyReader *bytes.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	var httpReq *http.Request
	if bodyReader != nil {
		httpReq, err = http.NewRequestWithContext(callCtx, method, targetURL.String(), bodyReader)
	} else {
		httpReq, err = http.NewRequestWithContext(callCtx, method, targetURL.String(), nil)
	}
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, "failed building HTTP request", err)
	}
	httpReq.Header = hdrs

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, c.classifyDoError(err, reqCtx, callCtx, cancelSource, redactor)
	}
	defer func() { _ = resp.Body.Close() }()

	var body []byte
	if !isNoBodyResponse(method, resp) {
		body, err = readBoundedResponse(resp.Body, strings.Join(resp.Header.Values("Content-Encoding"), ","), c.maxResponseBytes)
		if err != nil {
			return nil, c.classifyBodyError(err, reqCtx, callCtx, cancelSource, redactor)
		}
	}
	return &Response{
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     resp.Header.Clone(),
		Body:        body,
	}, nil
}

// HTTPClient returns a shallow copy of the underlying hardened *http.Client
// sharing the SSRF/IP-locking Transport and redirect policy without exposing
// mutable state of c.
// Why: Allows Streamable HTTP MCP clients (mcpbridge) to reuse httpx's exact
// DialContext IP locks and redirect rules without duplicating security code.
func (c *Client) HTTPClient() *http.Client {
	if c == nil || c.httpClient == nil {
		return nil
	}
	return &http.Client{
		Transport:     c.httpClient.Transport,
		CheckRedirect: c.httpClient.CheckRedirect,
		Timeout:       c.timeout,
	}
}

// CloseIdleConnections closes any idle keep-alive connections held by the
// underlying hardened HTTP transport.
func (c *Client) CloseIdleConnections() {
	if c == nil || c.httpClient == nil {
		return
	}
	c.httpClient.CloseIdleConnections()
}

// PrepareHeaders validates static and secret headers, resolves headers_env
// fail-closed (missing_secret_env), and returns a redactor seeded with secrets.
func (c *Client) PrepareHeaders(headers, headersEnv map[string]string) (http.Header, *redact.Redactor, error) {
	return c.prepareHeaders(Request{Headers: headers, HeadersEnv: headersEnv})
}

// IsRedirectBlockedError reports whether err was returned because httpx's
// CheckRedirect policy rejected an outbound redirect.
func IsRedirectBlockedError(err error) bool {
	return errors.Is(err, errRedirectBlocked)
}

func (c *Client) prepareHeaders(req Request) (http.Header, *redact.Redactor, error) {
	staticNorm, err := netguard.NormalizeHeaderMap(req.Headers, netguard.ValidateStaticHeaderName)
	if err != nil {
		return nil, nil, errcode.Wrap(errcode.InvalidParams, "invalid static headers", err)
	}
	secretNorm, err := netguard.NormalizeHeaderMap(req.HeadersEnv, netguard.ValidateSecretHeaderName)
	if err != nil {
		return nil, nil, errcode.Wrap(errcode.InvalidParams, "invalid secret header names", err)
	}
	hdrs := make(http.Header)
	redactor := redact.New()
	totalBytes := 0
	for k, v := range staticNorm {
		if err := netguard.ValidateHeaderValue(v); err != nil {
			return nil, nil, errcode.Wrap(errcode.InvalidParams, "invalid static header value", err)
		}
		hdrs.Set(k, v)
		totalBytes += len(k) + len(v)
	}
	for k, envName := range secretNorm {
		if _, collision := staticNorm[k]; collision {
			return nil, nil, errcode.Newf(errcode.InvalidParams, "header %q collides between headers and headers_env", k)
		}
		val, ok := c.envLookup(envName)
		if !ok || val == "" {
			return nil, nil, errcode.Newf(errcode.MissingSecretEnv, "required secret environment variable %q is missing or empty", envName)
		}
		if err := netguard.ValidateHeaderValue(val); err != nil {
			return nil, nil, errcode.Newf(errcode.MissingSecretEnv, "secret environment variable %q contains forbidden control characters", envName)
		}
		redactor.AddValues(val)
		hdrs.Set(k, val)
		totalBytes += len(k) + len(val)
	}
	if req.ContentType != "" {
		if err := netguard.ValidateHeaderValue(req.ContentType); err != nil {
			return nil, nil, errcode.Wrap(errcode.InvalidParams, "invalid content-type", err)
		}
		hdrs.Set("Content-Type", req.ContentType)
		totalBytes += len("Content-Type") + len(req.ContentType)
	}
	//Why: Explicitly request identity/gzip/deflate and disable Go's transparent gzip
	// so readBoundedResponse enforces strict byte caps on compressed and uncompressed payloads.
	// Set before header count/size checks so the outbound default is accounted in the limits.
	if hdrs.Get("Accept-Encoding") == "" {
		const defaultEnc = "gzip, deflate"
		hdrs.Set("Accept-Encoding", defaultEnc)
		totalBytes += len("Accept-Encoding") + len(defaultEnc)
	}
	if len(hdrs) > MaxHeaderCount {
		return nil, nil, errcode.Newf(errcode.InvalidParams, "outbound header count %d exceeds limit %d", len(hdrs), MaxHeaderCount)
	}
	if totalBytes > MaxTotalHeaderSize {
		return nil, nil, errcode.Newf(errcode.InvalidParams, "outbound headers size %d exceeds limit %d", totalBytes, MaxTotalHeaderSize)
	}
	return hdrs, redactor, nil
}

func (c *Client) buildHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	//Why: Construct a fresh hardened Transport instead of cloning http.DefaultTransport
	// so custom DialTLSContext/DialTLS/Proxy hooks installed globally by callers or
	// tests cannot bypass safeDialContext's per-hop SSRF/DNS-rebinding IP locks.
	tr := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return c.safeDialContext(ctx, dialer, network, addr)
		},
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: c.checkRedirect,
	}
}

func (c *Client) safeDialContext(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := c.lookupIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	targetIsHTTP := c.baseURL.Scheme == "http"
	hostIsPrivate := netguard.IsPrivateOrLocalHost(host)
	var allowed []netip.Addr
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if netguard.IsBlockedIP(ip) {
			return nil, fmt.Errorf("resolved IP %s is blocked by SSRF policy", ip)
		}
		if targetIsHTTP && !netguard.IsPrivateOrLoopbackIP(ip) {
			return nil, fmt.Errorf("http:// target %q resolved to non-private IP %s", host, ip)
		}
		if !targetIsHTTP && !c.allowPrivateDNS && !hostIsPrivate && netguard.IsPrivateOrLoopbackIP(ip) {
			return nil, fmt.Errorf("public https:// target %q resolved to private IP %s (DNS rebinding blocked)", host, ip)
		}
		allowed = append(allowed, ip)
	}
	var lastErr error
	for _, ip := range allowed {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func (c *Client) lookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.TrimSuffix(host, ".")); err == nil {
		return []netip.Addr{ip}, nil
	}
	if c.resolveIPs != nil {
		return c.resolveIPs(ctx, host)
	}
	raw, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if !c.allowRedirects {
		return errRedirectBlocked
	}
	if len(via) > maxRedirectHops {
		return fmt.Errorf("%w: exceeded maximum %d redirects", errRedirectBlocked, maxRedirectHops)
	}
	prev := via[len(via)-1].URL
	next := req.URL
	if next.User != nil || next.Opaque != "" {
		return fmt.Errorf("%w: redirect URL must not contain userinfo or opaque form", errRedirectBlocked)
	}
	if strings.EqualFold(prev.Scheme, "https") && !strings.EqualFold(next.Scheme, "https") {
		return fmt.Errorf("%w: HTTPS to HTTP downgrade forbidden", errRedirectBlocked)
	}
	if !sameOrigin(c.baseURL, next) {
		return fmt.Errorf("%w: cross-origin redirect to %s://%s forbidden", errRedirectBlocked, next.Scheme, next.Host)
	}
	if err := netguard.ValidateResolvedPath(c.baseURL.Path, next.EscapedPath()); err != nil {
		return fmt.Errorf("%w: %v", errRedirectBlocked, err)
	}
	if !netguard.WithinBasePath(c.baseURL.Path, next.Path) {
		return fmt.Errorf("%w: redirect path %q escapes base path %q", errRedirectBlocked, next.Path, c.baseURL.Path)
	}
	if len(next.RawQuery) > MaxQueryBytes {
		return fmt.Errorf("%w: redirect query length %d exceeds limit %d", errRedirectBlocked, len(next.RawQuery), MaxQueryBytes)
	}
	if len(next.String()) > MaxFullURLBytes {
		return fmt.Errorf("%w: redirect URL length %d exceeds limit %d", errRedirectBlocked, len(next.String()), MaxFullURLBytes)
	}
	return nil
}

func (c *Client) classifyDoError(err error, reqCtx, callCtx context.Context, cancelSource func() CancelSource, redactor *redact.Redactor) error {
	if errors.Is(err, errRedirectBlocked) {
		return errcode.New(errcode.RedirectBlocked, redactor.ScrubString(err.Error()))
	}
	if cancelSource() == CancelShutdown {
		return errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	if cancelSource() == CancelClient && reqCtx != nil && reqCtx.Err() != nil {
		return reqCtx.Err()
	}
	if isTimeoutErr(err, callCtx) {
		return errcode.New(errcode.UpstreamTimeout, "upstream request timed out")
	}
	return errcode.New(errcode.UpstreamUnreachable, redactor.ScrubString(err.Error()))
}

func (c *Client) classifyBodyError(err error, reqCtx, callCtx context.Context, cancelSource func() CancelSource, redactor *redact.Redactor) error {
	if cancelSource() == CancelShutdown {
		return errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	if cancelSource() == CancelClient && reqCtx != nil && reqCtx.Err() != nil {
		return reqCtx.Err()
	}
	if isTimeoutErr(err, callCtx) {
		return errcode.New(errcode.UpstreamTimeout, "upstream response read timed out")
	}
	var ce *errcode.Error
	if errors.As(err, &ce) && ce != nil && ce.Code != "" {
		//Why: Scrub ce.Message directly instead of ce.Error() so the error code prefix is not duplicated.
		msg := redactor.ScrubString(ce.Message)
		if ce.Cause != nil {
			return errcode.Wrap(ce.Code, msg, ce.Cause)
		}
		return errcode.New(ce.Code, msg)
	}
	return errcode.New(errcode.UpstreamUnreachable, redactor.ScrubString(err.Error()))
}

func isTimeoutErr(err error, callCtx context.Context) bool {
	if errors.Is(err, context.DeadlineExceeded) || (callCtx != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded)) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isNoBodyResponse(method string, resp *http.Response) bool {
	if resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		return true
	}
	if method == http.MethodHead {
		return true
	}
	code := resp.StatusCode
	return code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200)
}

// sameOrigin compares two URLs by normalized scheme, canonical hostname
// (normalizing IPv6 textual forms and trailing dots), and effective port.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if strings.HasSuffix(a.Host, ":") || strings.HasSuffix(b.Host, ":") {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	pa, pb := effectivePort(a), effectivePort(b)
	if pa == "" || pa != pb {
		return false
	}
	return canonicalOriginHost(a.Hostname()) == canonicalOriginHost(b.Hostname())
}

func effectivePort(u *url.URL) string {
	//Why: Normalize numeric ports (e.g. :0443 -> "443") so leading-zero or explicit
	// default ports match implicit scheme defaults consistently with netguard.
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
		return strconv.Itoa(n)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func canonicalOriginHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return h
}

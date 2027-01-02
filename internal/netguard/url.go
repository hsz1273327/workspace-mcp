package netguard

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// ValidateSideloadBaseURL validates an outbound sideload base URL.
// Public targets require https://; http:// is permitted only for private/local
// targets or when allowPrivateDNS is true (runtime dialer still locks http://
// to resolved private/loopback IPs).
func ValidateSideloadBaseURL(raw string, allowPrivateDNS bool) (*url.URL, error) {
	u, canonicalHost, addr, isIP, err := parseStrictBaseURL(raw)
	if err != nil {
		return nil, err
	}
	if isIP {
		if IsBlockedIP(addr) {
			return nil, fmt.Errorf("netguard: target IP %q is blocked", u.Hostname())
		}
		if u.Scheme == "http" && !IsPrivateOrLoopbackIP(addr) {
			return nil, fmt.Errorf("netguard: http:// is only permitted for private or loopback IPs, got %q", u.Hostname())
		}
	} else if u.Scheme == "http" && !IsPrivateOrLocalHost(canonicalHost) && !allowPrivateDNS {
		return nil, fmt.Errorf("netguard: public target %q must use https:// (or set allow_private_dns for internal DNS)", canonicalHost)
	}
	if ep := u.EscapedPath(); ep != "" {
		if err := validateStaticPath(ep, false); err != nil {
			return nil, fmt.Errorf("netguard: invalid base URL path: %w", err)
		}
	}
	return u, nil
}

// IsPublicHTTPSBaseURL reports whether raw is a valid public https:// base URL
// (neither localhost/host.docker.internal nor a private/loopback literal IP).
func IsPublicHTTPSBaseURL(raw string) bool {
	u, err := ValidateSideloadBaseURL(raw, false)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && !IsPrivateOrLocalHost(u.Hostname())
}

// ValidateEndpointPath validates an endpoint template path (e.g. "/v1/items/{id}")
// against the strict ASCII static-path allowlist (no '%', no traversal, no empty
// segments, and only [A-Za-z0-9_-]+ placeholders). An empty endpointPath is
// permitted and resolves to the base URL's own path in JoinEndpointPath.
func ValidateEndpointPath(endpointPath string) error {
	//Why: JoinEndpointPath normalizes with path.Clean, which strips trailing
	// slashes; rejecting non-root trailing slashes at validation time prevents
	// silent route mutation between config and runtime requests.
	if len(endpointPath) > 1 && strings.HasSuffix(endpointPath, "/") {
		return fmt.Errorf("netguard: endpoint_path must not have a trailing slash")
	}
	return validateStaticPath(endpointPath, true)
}

// ValidatePathParam validates a single raw path parameter value before
// substitution. Percent signs ('%') are forbidden so callers pass raw business
// identifiers that net/url encodes exactly once.
func ValidatePathParam(val string) error {
	if val == "" {
		return fmt.Errorf("netguard: path parameter must not be empty")
	}
	if hasControlOrSpace(val) {
		return fmt.Errorf("netguard: path parameter contains control characters or whitespace")
	}
	if strings.ContainsAny(val, "%/\\?#;") {
		return fmt.Errorf("netguard: path parameter must not contain percent, path separators, matrix delimiter, query, or fragment")
	}
	if isDotTraversalSegment(val) {
		return fmt.Errorf("netguard: path parameter must not be dot traversal segment")
	}
	return nil
}

// ValidateResolvedPath validates an absolute remote redirect path (its
// EscapedPath) using single-layer percent-decoding only, rejecting nested
// percent-encoding (any remaining '%' after one decode), control characters,
// traversal, or escapes outside basePath.
func ValidateResolvedPath(basePath, escapedPath string) error {
	if hasControlOrSpace(escapedPath) {
		return fmt.Errorf("netguard: resolved path contains control characters or whitespace")
	}
	if err := validateRawSegments(escapedPath); err != nil {
		return err
	}
	//Why: Reject percent-encoded forward slashes (%2f/%2F) before unescaping so
	// remote redirects cannot introduce client/upstream path-segment ambiguity.
	if strings.Contains(strings.ToLower(escapedPath), "%2f") {
		return fmt.Errorf("netguard: resolved path must not contain percent-encoded slash")
	}
	//Why: Remote servers may legitimately return single-layer percent-encoded
	// Location paths (e.g. /api/v1/files/foo%20bar or UTF-8). Allow exactly one
	// decode and fail closed if any '%' remains to block multi-layer smuggling.
	unescaped, err := url.PathUnescape(escapedPath)
	if err != nil {
		return fmt.Errorf("netguard: invalid percent-encoding in resolved path: %w", err)
	}
	if strings.ContainsRune(unescaped, '%') {
		return fmt.Errorf("netguard: resolved path must not contain nested percent-encoding")
	}
	for _, r := range unescaped {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("netguard: resolved path decodes to forbidden control characters")
		}
	}
	if err := validateRawSegments(unescaped); err != nil {
		return err
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(unescaped, "/"))
	if !WithinBasePath(basePath, cleaned) {
		return fmt.Errorf("netguard: resolved path %q escapes base path %q", cleaned, basePath)
	}
	return nil
}

// JoinEndpointPath substitutes raw pathParams into endpointPath and joins it
// onto base while enforcing a canonicalized segment-boundary basePath fence.
func JoinEndpointPath(base *url.URL, endpointPath string, pathParams map[string]string) (*url.URL, error) {
	if base == nil {
		return nil, fmt.Errorf("netguard: base URL must not be nil")
	}
	if err := ValidateEndpointPath(endpointPath); err != nil {
		return nil, err
	}
	expanded, err := expandPathParams(endpointPath, pathParams)
	if err != nil {
		return nil, err
	}
	basePath := normalizeBasePath(base.Path)
	rel := strings.TrimPrefix(expanded, "/")
	var joined string
	if rel == "" {
		joined = basePath
	} else if basePath == "/" {
		joined = "/" + rel
	} else {
		joined = basePath + "/" + rel
	}
	cleaned := path.Clean(joined)
	if !WithinBasePath(basePath, cleaned) {
		return nil, fmt.Errorf("netguard: resolved path %q escapes base path %q", cleaned, basePath)
	}
	out := *base
	out.Path = cleaned
	out.RawPath = ""
	out.RawQuery = ""
	out.Fragment = ""
	return &out, nil
}

// WithinBasePath reports whether targetPath stays within basePath at a segment
// boundary (e.g. "/api" allows "/api" and "/api/v1", but rejects "/apiv2").
func WithinBasePath(basePath, targetPath string) bool {
	bp := normalizeBasePath(basePath)
	tp := path.Clean("/" + strings.TrimPrefix(targetPath, "/"))
	if bp == "/" {
		return strings.HasPrefix(tp, "/")
	}
	return tp == bp || strings.HasPrefix(tp, bp+"/")
}

var internalListenerCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

var internalListenerMetadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure wireserver / metadata
	netip.MustParsePrefix("fd00:ec2::/64"),      // AWS EC2 IPv6 metadata / DNS
	netip.MustParsePrefix("fd20:ce::/64"),       // Oracle / cloud IPv6 metadata
}

// IsInternalListenerIP reports whether addr is a loopback (127.0.0.0/8, ::1),
// private (RFC1918, ULA fc00::/7), or CGNAT/Tailscale (100.64.0.0/10) IP address
// permitted for isolated internal-listener binds, source IPs, and HTTP origins,
// excluding cloud metadata endpoints.
func IsInternalListenerIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range internalListenerMetadataPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return addr.IsLoopback() || addr.IsPrivate() || internalListenerCGNATPrefix.Contains(addr)
}

// StrictOrigin validates and normalizes an origin (<scheme>://<host>[:<port>])
// with no path, userinfo, query, fragment, wildcard, or non-loopback http.
func StrictOrigin(raw string) (string, error) {
	u, canonicalHost, addr, isIP, err := parseStrictBaseURL(raw)
	if err != nil {
		return "", err
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("netguard: origin %q must not include a path", raw)
	}
	if u.Scheme == "http" && !IsLoopbackHost(canonicalHost) {
		return "", fmt.Errorf("netguard: http origin is only permitted for loopback hosts, got %q", canonicalHost)
	}
	return formatOrigin(u, canonicalHost, addr, isIP), nil
}

// InternalStrictOrigin validates and normalizes an origin for the isolated
// internal listener. Unlike StrictOrigin, plain http:// is permitted for
// loopback hosts and literal RFC1918/ULA/CGNAT private IPs (never public IPs
// or arbitrary non-loopback hostnames).
func InternalStrictOrigin(raw string) (string, error) {
	u, canonicalHost, addr, isIP, err := parseStrictBaseURL(raw)
	if err != nil {
		return "", err
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("netguard: origin %q must not include a path", raw)
	}
	if u.Scheme == "http" && !IsLoopbackHost(canonicalHost) && (!isIP || !IsInternalListenerIP(addr)) {
		return "", fmt.Errorf("netguard: internal http origin is only permitted for loopback or private/CGNAT IP hosts, got %q", canonicalHost)
	}
	return formatOrigin(u, canonicalHost, addr, isIP), nil
}

// ViewerBase validates and normalizes a CSP-safe public base URL with optional
// clean ASCII path prefix (no trailing slash, no percent-encoding, no traversal,
// query, fragment, or CSP wildcards/delimiters).
func ViewerBase(raw string) (string, error) {
	u, canonicalHost, addr, isIP, err := parseStrictBaseURL(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "http" && !IsLoopbackHost(canonicalHost) {
		return "", fmt.Errorf("netguard: http viewer base is only permitted for loopback hosts, got %q", canonicalHost)
	}
	if ep := u.EscapedPath(); ep != "" {
		if err := validateStaticPath(ep, false); err != nil {
			return "", fmt.Errorf("netguard: invalid viewer base path: %w", err)
		}
	}
	origin := formatOrigin(u, canonicalHost, addr, isIP)
	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	if cleanPath == "" || cleanPath == "/" {
		return origin, nil
	}
	return origin + cleanPath, nil
}

func parseStrictBaseURL(raw string) (*url.URL, string, netip.Addr, bool, error) {
	if raw == "" {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: URL must not be empty")
	}
	if hasControlOrSpace(raw) {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: URL contains control characters or whitespace")
	}
	if strings.ContainsRune(raw, '\\') {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: URL must not contain backslash")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: invalid URL %q: %w", raw, err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: unsupported URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: URL must not contain query or fragment")
	}
	canonicalHost, addr, isIP, err := parseStrictHost(u.Hostname())
	if err != nil {
		return nil, "", netip.Addr{}, false, err
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, "", netip.Addr{}, false, fmt.Errorf("netguard: URL host %q must not end with empty port separator ':'", u.Host)
	}
	if port := u.Port(); port != "" {
		if _, err := parseCanonicalPort(port); err != nil {
			return nil, "", netip.Addr{}, false, err
		}
	}
	return u, canonicalHost, addr, isIP, nil
}

// validateStaticPath enforces a strict ASCII allowlist for static config paths
// (base_url path, endpoint_path templates, and ViewerBase path).
// Why: Forbidding '%' and restricting characters to [A-Za-z0-9/._~:@-] (plus
// [A-Za-z0-9_-]+ placeholders in endpoint templates) eliminates all percent-
// encoding smuggling, CSP delimiter injection, and startup/runtime drift.
func validateStaticPath(p string, allowPlaceholders bool) error {
	if p == "" {
		return nil
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("netguard: path must not contain empty segments (//)")
	}
	for i := 0; i < len(p); {
		if allowPlaceholders && p[i] == '{' {
			j := i + 1
			for j < len(p) && p[j] != '}' {
				if !isPlaceholderNameByte(p[j]) {
					return fmt.Errorf("netguard: invalid character %q in path placeholder", p[j])
				}
				j++
			}
			if j >= len(p) {
				return fmt.Errorf("netguard: unmatched '{' in endpoint path %q", p)
			}
			if j == i+1 {
				return fmt.Errorf("netguard: empty path placeholder in %q", p)
			}
			i = j + 1
			continue
		}
		if !isSafeStaticPathByte(p[i]) {
			return fmt.Errorf("netguard: path contains forbidden character %q", p[i])
		}
		i++
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("netguard: path must not contain dot traversal segment %q", seg)
		}
	}
	return nil
}

func isSafeStaticPathByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '/' || c == '-' || c == '_' || c == '.' || c == '~' || c == ':' || c == '@'
}

func isPlaceholderNameByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-'
}

func validateRawSegments(p string) error {
	if p == "" || p == "/" {
		return nil
	}
	if strings.ContainsAny(p, "\\?#") {
		return fmt.Errorf("netguard: path must not contain backslash, query, or fragment")
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("netguard: path must not contain empty segments (//)")
	}
	for _, seg := range strings.Split(p, "/") {
		if isDotTraversalSegment(seg) {
			return fmt.Errorf("netguard: path must not contain dot traversal segment %q", seg)
		}
	}
	return nil
}

// isDotTraversalSegment reports whether seg normalizes to "." or ".." after
// stripping upstream matrix-parameter suffixes (Tomcat/Spring `;...`) and
// trailing spaces/dots (IIS/Windows).
func isDotTraversalSegment(seg string) bool {
	if semi := strings.IndexByte(seg, ';'); semi >= 0 {
		seg = seg[:semi]
	}
	if seg == "" {
		return false
	}
	//Why: Reject ".", "..", and mixed trailing dot/space traversal forms (e.g.
	// ".. .", ".. ..") after stripping matrix params (Tomcat/Spring `;...`) or
	// trailing dots/spaces (IIS/Windows).
	base := strings.TrimRight(seg, ". ")
	if base == "" {
		return strings.ContainsRune(seg, '.')
	}
	return base == "." || base == ".."
}

func expandPathParams(tmpl string, params map[string]string) (string, error) {
	if !strings.ContainsAny(tmpl, "{}") {
		return tmpl, nil
	}
	var b strings.Builder
	for i := 0; i < len(tmpl); {
		if tmpl[i] != '{' {
			b.WriteByte(tmpl[i])
			i++
			continue
		}
		end := strings.IndexByte(tmpl[i+1:], '}')
		key := tmpl[i+1 : i+1+end]
		val, ok := params[key]
		if !ok {
			return "", fmt.Errorf("netguard: missing required path parameter %q", key)
		}
		if err := ValidatePathParam(val); err != nil {
			return "", fmt.Errorf("netguard: invalid path parameter %q: %w", key, err)
		}
		//Why: Insert raw validated val directly so url.URL.String()/EscapedPath()
		// performs percent-encoding exactly once without double-encoding.
		b.WriteString(val)
		i += end + 2
	}
	return b.String(), nil
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func normalizeBasePath(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	return path.Clean("/" + strings.TrimPrefix(p, "/"))
}

func parseCanonicalPort(port string) (int, error) {
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return 0, fmt.Errorf("netguard: invalid numeric port %q", port)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("netguard: invalid port %q", port)
	}
	return n, nil
}

func formatOrigin(u *url.URL, canonicalHost string, addr netip.Addr, isIP bool) string {
	//Why: Canonicalize trailing dots, IPv4/IPv6 literals (unmapped, compressed,
	// zone-stripped), and leading-zero/default ports so StrictOrigin and ViewerBase
	// produce allowlist-consistent origins matching httpx.canonicalOriginHost.
	host := canonicalHost
	if isIP && addr.Unmap().Is6() {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		if n, err := parseCanonicalPort(port); err == nil {
			if (u.Scheme == "http" && n == 80) || (u.Scheme == "https" && n == 443) {
				return u.Scheme + "://" + host
			}
			return u.Scheme + "://" + host + ":" + strconv.Itoa(n)
		}
		return u.Scheme + "://" + host + ":" + port
	}
	return u.Scheme + "://" + host
}

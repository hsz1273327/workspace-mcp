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
	u, err := parseStrictBaseURL(raw)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	//Why: Strip a single trailing dot before IP literal detection so hosts like
	// "169.254.169.254." cannot bypass blocked/private IP classification as hostnames.
	if addr, ipErr := netip.ParseAddr(strings.TrimSuffix(host, ".")); ipErr == nil {
		if IsBlockedIP(addr) {
			return nil, fmt.Errorf("netguard: target IP %q is blocked", host)
		}
		if u.Scheme == "http" && !IsPrivateOrLoopbackIP(addr) {
			return nil, fmt.Errorf("netguard: http:// is only permitted for private or loopback IPs, got %q", host)
		}
	} else if u.Scheme == "http" && !IsPrivateOrLocalHost(host) && !allowPrivateDNS {
		return nil, fmt.Errorf("netguard: public target %q must use https:// (or set allow_private_dns for internal DNS)", host)
	}
	if ep := u.EscapedPath(); ep != "" {
		if _, err := ValidateUnescapedPath(ep); err != nil {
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

// ValidateEndpointPath checks an endpoint template path (e.g. "/v1/items/{id}")
// for traversal, encoded separators, backslashes, or query/fragment smuggling.
func ValidateEndpointPath(endpointPath string) error {
	if endpointPath == "" {
		return nil
	}
	if hasControlOrSpace(endpointPath) {
		return fmt.Errorf("netguard: endpoint path contains control characters or whitespace")
	}
	if strings.ContainsAny(endpointPath, "?#\\") {
		return fmt.Errorf("netguard: endpoint path must not contain query, fragment, or backslash")
	}
	if strings.Contains(endpointPath, "//") {
		return fmt.Errorf("netguard: endpoint path must not contain empty segments (//)")
	}
	if hasForbiddenPercentSequence(endpointPath) {
		return fmt.Errorf("netguard: endpoint path contains forbidden percent-encoded separator or dot")
	}
	for _, seg := range strings.Split(endpointPath, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("netguard: endpoint path must not contain dot segments")
		}
	}
	return nil
}

// ValidatePathParam validates a single path parameter value before substitution.
func ValidatePathParam(val string) error {
	if val == "" {
		return fmt.Errorf("netguard: path parameter must not be empty")
	}
	//Why: Iteratively unescape up to maxPathUnescapeDepth layers so double- or
	// single-encoded controls (%0a, %250a) and traversal (%252e%252e, %252f)
	// cannot pass path-param validation and be decoded by proxies/upstreams.
	// Every decoded layer is validated, and remaining %XX beyond the depth cap
	// fail closed so 4+ layer smuggling (e.g. %2525250a, %2525253f) is rejected.
	cur := val
	if err := validatePathParamLayer(cur); err != nil {
		return err
	}
	for depth := 0; depth < maxPathUnescapeDepth; depth++ {
		next, changed := unescapeValidPercentOnly(cur)
		if !changed {
			return nil
		}
		if err := validatePathParamLayer(next); err != nil {
			return err
		}
		cur = next
	}
	if _, stillEncoded := unescapeValidPercentOnly(cur); stillEncoded {
		return fmt.Errorf("netguard: path parameter exceeds maximum percent-encoding nesting depth")
	}
	return nil
}

func validatePathParamLayer(cur string) error {
	if hasControlOrSpace(cur) {
		return fmt.Errorf("netguard: path parameter contains control characters or whitespace")
	}
	if strings.ContainsAny(cur, "/\\?#") {
		return fmt.Errorf("netguard: path parameter must not contain path separators, query, or fragment")
	}
	if cur == "." || cur == ".." || strings.Contains(cur, "..") {
		return fmt.Errorf("netguard: path parameter must not contain dot traversal")
	}
	if hasForbiddenPercentSequence(cur) {
		return fmt.Errorf("netguard: path parameter contains forbidden percent-encoded sequence")
	}
	return nil
}

// JoinEndpointPath substitutes pathParams into endpointPath and joins it onto
// base while enforcing a canonicalized segment-boundary basePath fence.
// maxPathUnescapeDepth bounds iterative percent-decoding to catch double- or
// triple-encoded traversal/control smuggling (e.g. %252e%252e, %250a).
const maxPathUnescapeDepth = 3

// ValidateUnescapedPath validates rawPath against ValidateEndpointPath and
// iteratively percent-decodes up to maxPathUnescapeDepth layers, rejecting
// decoded control characters, traversal, or forbidden percent sequences at
// every layer. Returns the single-unescaped path for URL assignment.
func ValidateUnescapedPath(rawPath string) (string, error) {
	if err := ValidateEndpointPath(rawPath); err != nil {
		return "", err
	}
	//Why: Unescape valid percent-encoded literals (e.g. %20) once for URL.Path
	// assignment while checking subsequent decode layers so double-encoded
	// traversal (%252e%252e) and encoded controls (%0a, %250a) are rejected.
	firstUnescaped, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", fmt.Errorf("netguard: invalid percent-encoding in path: %w", err)
	}
	//Why: Validate every decoded layer and fail closed if valid %XX sequences
	// remain after maxPathUnescapeDepth decodes so 4+ layer smuggling cannot bypass.
	cur := firstUnescaped
	if err := validateDecodedPathLayer(cur); err != nil {
		return "", err
	}
	for depth := 1; depth < maxPathUnescapeDepth; depth++ {
		next, changed := unescapeValidPercentOnly(cur)
		if !changed {
			return firstUnescaped, nil
		}
		if err := validateDecodedPathLayer(next); err != nil {
			return "", err
		}
		cur = next
	}
	if _, stillEncoded := unescapeValidPercentOnly(cur); stillEncoded {
		return "", fmt.Errorf("netguard: path exceeds maximum percent-encoding nesting depth")
	}
	return firstUnescaped, nil
}

func validateDecodedPathLayer(cur string) error {
	if hasControlOrSpace(strings.ReplaceAll(cur, " ", "")) {
		return fmt.Errorf("netguard: path decodes to forbidden control characters")
	}
	if strings.ContainsAny(cur, "?#") {
		return fmt.Errorf("netguard: path decodes to forbidden query or fragment delimiter")
	}
	return validatePathNoTraversal(cur)
}

// ValidateResolvedPath validates an absolute resolved/redirect path (its
// EscapedPath) with full bounded unescaping, control/traversal checks, and
// segment-boundary WithinBasePath fencing against basePath.
func ValidateResolvedPath(basePath, escapedPath string) error {
	unescaped, err := ValidateUnescapedPath(escapedPath)
	if err != nil {
		return err
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(unescaped, "/"))
	if !WithinBasePath(basePath, cleaned) {
		return fmt.Errorf("netguard: resolved path %q escapes base path %q", cleaned, basePath)
	}
	return nil
}

func JoinEndpointPath(base *url.URL, endpointPath string, pathParams map[string]string) (*url.URL, error) {
	if base == nil {
		return nil, fmt.Errorf("netguard: base URL must not be nil")
	}
	unescapedTemplate, err := ValidateUnescapedPath(endpointPath)
	if err != nil {
		return nil, err
	}
	expanded, err := expandPathParams(unescapedTemplate, pathParams)
	if err != nil {
		return nil, err
	}
	//Why: Adjacent placeholders or placeholder+literal suffixes can combine safe
	// segments into forbidden encoded sequences (e.g. "%" + "0a" -> "%0a"); re-run
	// full iterative percent-decode validation over the concatenated path.
	if err := validateExpandedPath(expanded); err != nil {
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

// StrictOrigin validates and normalizes an origin (<scheme>://<host>[:<port>])
// with no path, userinfo, query, fragment, wildcard, or non-loopback http.
func StrictOrigin(raw string) (string, error) {
	u, err := parseStrictBaseURL(raw)
	if err != nil {
		return "", err
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("netguard: origin %q must not include a path", raw)
	}
	if u.Scheme == "http" && !IsLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("netguard: http origin is only permitted for loopback hosts, got %q", u.Hostname())
	}
	return formatOrigin(u), nil
}

// ViewerBase validates and normalizes a CSP-safe public base URL with optional
// clean path prefix (no trailing slash, no traversal/query/fragment/wildcards).
func ViewerBase(raw string) (string, error) {
	u, err := parseStrictBaseURL(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "http" && !IsLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("netguard: http viewer base is only permitted for loopback hosts, got %q", u.Hostname())
	}
	if hasControlOrSpace(u.Path) {
		return "", fmt.Errorf("netguard: viewer base path contains forbidden control character or whitespace")
	}
	if u.EscapedPath() != "" {
		if _, err := ValidateUnescapedPath(u.EscapedPath()); err != nil {
			return "", fmt.Errorf("netguard: invalid viewer base path: %w", err)
		}
	}
	if err := validateCSPSafePath(u.EscapedPath()); err != nil {
		return "", err
	}
	origin := formatOrigin(u)
	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	if cleanPath == "" || cleanPath == "/" {
		return origin, nil
	}
	return origin + cleanPath, nil
}

func parseStrictBaseURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("netguard: URL must not be empty")
	}
	if hasControlOrSpace(raw) {
		return nil, fmt.Errorf("netguard: URL contains control characters or whitespace")
	}
	if strings.ContainsRune(raw, '\\') {
		return nil, fmt.Errorf("netguard: URL must not contain backslash")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("netguard: invalid URL %q: %w", raw, err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("netguard: unsupported URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("netguard: URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return nil, fmt.Errorf("netguard: URL must not contain query or fragment")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("netguard: URL host must not be empty")
	}
	if strings.ContainsRune(host, '*') {
		return nil, fmt.Errorf("netguard: URL host must not contain wildcard")
	}
	//Why: Reject non-ASCII hostnames fail-closed so net/http IDNA normalization cannot
	// reinterpret fullwidth/Unicode homoglyphs (e.g. ｌｏｃａｌｈｏｓｔ, １２７。０。０。１)
	// into loopback or private targets after URL classification.
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return nil, fmt.Errorf("netguard: non-ASCII host %q is not permitted", host)
		}
	}
	if isNonCanonicalNumericIPv4Host(host) {
		return nil, fmt.Errorf("netguard: non-canonical numeric IPv4 host %q is not permitted", host)
	}
	if port := u.Port(); port != "" {
		if _, err := parseCanonicalPort(port); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func expandPathParams(tmpl string, params map[string]string) (string, error) {
	if !strings.ContainsAny(tmpl, "{}") {
		return tmpl, nil
	}
	var b strings.Builder
	i := 0
	for i < len(tmpl) {
		if tmpl[i] == '}' {
			return "", fmt.Errorf("netguard: unmatched '}' in endpoint path %q", tmpl)
		}
		if tmpl[i] != '{' {
			b.WriteByte(tmpl[i])
			i++
			continue
		}
		end := strings.IndexByte(tmpl[i+1:], '}')
		if end < 0 {
			return "", fmt.Errorf("netguard: unmatched '{' in endpoint path %q", tmpl)
		}
		key := tmpl[i+1 : i+1+end]
		if key == "" {
			return "", fmt.Errorf("netguard: empty path placeholder in %q", tmpl)
		}
		val, ok := params[key]
		if !ok {
			return "", fmt.Errorf("netguard: missing required path parameter %q", key)
		}
		if err := ValidatePathParam(val); err != nil {
			return "", fmt.Errorf("netguard: invalid path parameter %q: %w", key, err)
		}
		//Why: Insert decoded val directly so url.URL.String()/EscapedPath() escapes
		// exactly once instead of double-encoding '%' into '%25'.
		b.WriteString(val)
		i += end + 2
	}
	return b.String(), nil
}

// validateExpandedPath runs bounded iterative percent-decoding over an expanded
// endpoint path (allowing literal spaces from %20 template/param segments) and
// rejects control chars, query/fragment delimiters, backslashes, empty/dot
// segments, and forbidden percent sequences at every layer.
func validateExpandedPath(expanded string) error {
	//Why: Use unescapeValidPercentOnly so legitimate literal '%' (from %25 in
	// templates or raw path params like "100%") is preserved while still
	// rejecting composed forbidden %XX sequences at every decoded layer.
	cur := expanded
	if err := validateDecodedPathLayer(cur); err != nil {
		return err
	}
	for depth := 0; depth < maxPathUnescapeDepth; depth++ {
		next, changed := unescapeValidPercentOnly(cur)
		if !changed {
			return nil
		}
		if err := validateDecodedPathLayer(next); err != nil {
			return err
		}
		cur = next
	}
	if _, stillEncoded := unescapeValidPercentOnly(cur); stillEncoded {
		return fmt.Errorf("netguard: expanded endpoint path exceeds maximum percent-encoding depth")
	}
	return nil
}

func validatePathNoTraversal(p string) error {
	if p == "" || p == "/" {
		return nil
	}
	if strings.ContainsRune(p, '\\') {
		return fmt.Errorf("netguard: path must not contain backslash")
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("netguard: path must not contain empty segments (//)")
	}
	if hasForbiddenPercentSequence(p) {
		return fmt.Errorf("netguard: path contains forbidden percent-encoded sequence")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("netguard: path must not contain dot traversal segment %q", seg)
		}
	}
	return nil
}

func hasForbiddenPercentSequence(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%00") ||
		strings.Contains(lower, "%3f") ||
		strings.Contains(lower, "%23")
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
	cleaned := path.Clean("/" + strings.TrimPrefix(p, "/"))
	return cleaned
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

func formatOrigin(u *url.URL) string {
	//Why: Canonicalize trailing dots, IPv4/IPv6 literals (unmapped, compressed,
	// zone-stripped), and leading-zero/default ports so StrictOrigin and ViewerBase
	// produce allowlist-consistent origins matching httpx.canonicalOriginHost.
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		host = addr.String()
		if addr.Is6() {
			host = "[" + host + "]"
		}
	} else if strings.Contains(host, ":") {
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

// validateCSPSafePath rejects wildcards (*, %2a), CSP delimiter/quote characters,
// and control characters at every iteratively decoded layer of a viewer base path.
func validateCSPSafePath(escapedPath string) error {
	//Why: Check CSP-forbidden delimiters, wildcards, and control characters at
	// every iteratively decoded layer so multi-encoded payloads (%252a, %253b,
	// %2527) cannot bypass the CSP source-expression fence.
	cur := escapedPath
	if err := checkCSPSafeLayer(cur); err != nil {
		return err
	}
	for depth := 0; depth < maxPathUnescapeDepth; depth++ {
		next, changed := unescapeValidPercentOnly(cur)
		if !changed {
			return nil
		}
		if err := checkCSPSafeLayer(next); err != nil {
			return err
		}
		cur = next
	}
	if _, stillEncoded := unescapeValidPercentOnly(cur); stillEncoded {
		return fmt.Errorf("netguard: viewer base path exceeds maximum percent-encoding nesting depth")
	}
	return nil
}

func checkCSPSafeLayer(cur string) error {
	if hasControlOrSpace(cur) {
		return fmt.Errorf("netguard: viewer base path contains forbidden control character or whitespace")
	}
	if strings.ContainsAny(cur, "*;,'\"`<>") {
		return fmt.Errorf("netguard: viewer base path contains forbidden CSP wildcard or delimiter character")
	}
	if strings.Contains(strings.ToLower(cur), "%2a") {
		return fmt.Errorf("netguard: viewer base path must not contain percent-encoded wildcard (%%2a)")
	}
	return nil
}

// unescapeValidPercentOnly decodes valid %XX hex sequences in s while leaving
// literal '%' characters followed by non-hex bytes intact.
// Why: Paths containing a literal percent sign (encoded as %25, e.g. /%25v1)
// decode to %v1 on layer 1; url.PathUnescape would error on %v1, whereas
// decoding only valid %XX sequences preserves literal % while still catching
// nested smuggling such as /%25v1/%252e%252e.
func unescapeValidPercentOnly(s string) (string, bool) {
	if !strings.ContainsRune(s, '%') {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHexDigit(s[i+1])
			lo, ok2 := fromHexDigit(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 3
				changed = true
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

func fromHexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

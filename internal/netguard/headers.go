package netguard

import (
	"fmt"
	"net/http"
	"strings"
)

var staticHeaderAllowlist = map[string]struct{}{
	"accept":          {},
	"accept-language": {},
	"user-agent":      {},
	"x-request-id":    {},
}

var reservedOutboundHeaders = map[string]struct{}{
	"host":                {},
	"content-length":      {},
	"transfer-encoding":   {},
	"connection":          {},
	"keep-alive":          {},
	"te":                  {},
	"trailer":             {},
	"upgrade":             {},
	"expect":              {},
	"proxy-authorization": {},
	"proxy-connection":    {},
	"proxy-authenticate":  {},
}

// ValidateStaticHeaderName enforces the strict non-secret static header allowlist.
func ValidateStaticHeaderName(name string) error {
	if err := validateHeaderToken(name); err != nil {
		return err
	}
	if _, ok := staticHeaderAllowlist[strings.ToLower(name)]; !ok {
		return fmt.Errorf("netguard: static header %q is not in allowlist (Accept, Accept-Language, User-Agent, X-Request-Id)", name)
	}
	return nil
}

// ValidateSecretHeaderName enforces the shared outbound header-name predicate
// for HeadersEnv and BlenderConfig.AuthHeader: rejects hop-by-hop and reserved
// transport/framing headers while allowing Authorization and custom auth headers.
func ValidateSecretHeaderName(name string) error {
	if err := validateHeaderToken(name); err != nil {
		return err
	}
	lower := strings.ToLower(name)
	if _, blocked := reservedOutboundHeaders[lower]; blocked || strings.HasPrefix(lower, "proxy-") {
		return fmt.Errorf("netguard: outbound header %q is reserved or hop-by-hop", name)
	}
	return nil
}

// ValidateHeaderValue rejects CR, LF, NUL, and other control characters in header values.
func ValidateHeaderValue(val string) error {
	for _, r := range val {
		if (r < 0x20 && r != '	') || r == 0x7f {
			return fmt.Errorf("netguard: header value contains forbidden control character")
		}
	}
	return nil
}

// NormalizeHeaderMap validates header names with nameValidator, rejects
// case-insensitive duplicate keys, and returns canonical MIME header keys.
func NormalizeHeaderMap(headers map[string]string, nameValidator func(string) error) (map[string]string, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(headers))
	seenLower := make(map[string]string, len(headers))
	for k, v := range headers {
		if nameValidator != nil {
			if err := nameValidator(k); err != nil {
				return nil, err
			}
		} else if err := validateHeaderToken(k); err != nil {
			return nil, err
		}
		lower := strings.ToLower(k)
		if prev, exists := seenLower[lower]; exists {
			return nil, fmt.Errorf("netguard: duplicate header name %q collides with %q", k, prev)
		}
		seenLower[lower] = k
		out[http.CanonicalHeaderKey(k)] = v
	}
	return out, nil
}

func validateHeaderToken(name string) error {
	if name == "" {
		return fmt.Errorf("netguard: header name must not be empty")
	}
	for i := 0; i < len(name); i++ {
		if !isHTTPTokenChar(name[i]) {
			return fmt.Errorf("netguard: header name %q contains invalid character %q", name, name[i])
		}
	}
	return nil
}

func isHTTPTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

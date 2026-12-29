package security

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/netguard"
)

var forbiddenInternalProxyHeaders = []string{
	"CF-Connecting-IP",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"Forwarded",
}

// StaticBearerVerifier validates requests against a single constant-time static Bearer token
// for the isolated internal listener.
type StaticBearerVerifier struct {
	tokenHash [32]byte
	clientID  string
}

// NewStaticBearerVerifier constructs a fail-closed static Bearer token verifier.
func NewStaticBearerVerifier(token, clientID string) (*StaticBearerVerifier, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil, errors.New("static bearer token cannot be empty")
	}
	return &StaticBearerVerifier{
		tokenHash: sha256.Sum256([]byte(trimmed)),
		clientID:  strings.TrimSpace(clientID),
	}, nil
}

// Middleware enforces a single valid Authorization: Bearer <token> header using
// constant-time comparison and attaches ProvenanceBearer (and optional client_id).
func (v *StaticBearerVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, present, valid := ParseBearerAuthorization(r)
		if !present || !valid {
			writeUnauthorized(w, "", "missing or invalid Authorization header")
			return
		}
		//Why: Compare fixed-length SHA-256 digests so subtle.ConstantTimeCompare cannot
		// return early on length mismatch and leak token length (matching constantTimeSecretEqual).
		gotHash := sha256.Sum256([]byte(tok))
		if subtle.ConstantTimeCompare(gotHash[:], v.tokenHash[:]) != 1 {
			writeUnauthorized(w, "", "invalid Bearer token")
			return
		}
		ctx := WithProvenance(WithBearerAuthenticated(r.Context()), ProvenanceBearer)
		if v.clientID != "" {
			ctx = WithOAuthClientID(ctx, v.clientID)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// InternalBypassVerifier authenticates requests on an opt-in no-auth internal listener
// with ProvenanceLocalDevBypass so browser Origin/Sec-Fetch-Site CSRF guards still run.
type InternalBypassVerifier struct {
	clientID string
}

// NewInternalBypassVerifier constructs an opt-in bypass verifier for the internal listener.
func NewInternalBypassVerifier(clientID string) *InternalBypassVerifier {
	return &InternalBypassVerifier{clientID: strings.TrimSpace(clientID)}
}

// Middleware attaches ProvenanceLocalDevBypass (and optional client_id) to the request context.
func (v *InternalBypassVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithProvenance(r.Context(), ProvenanceLocalDevBypass)
		if v.clientID != "" {
			ctx = WithOAuthClientID(ctx, v.clientID)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RejectProxyHeadersMiddleware fails closed with 403 Forbidden whenever a request carries
// standard reverse-proxy forwarding headers on the internal listener.
//
// Why: Defense-in-depth guardrail catching accidental edge proxy routing (e.g., Cloudflare
// Tunnel or Nginx) to the internal port. It is not a standalone boundary against local
// NAT/port-forwarding that omits these headers, which is why non-loopback/wildcard binds
// require auth_mode="bearer".
func RejectProxyHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, hdr := range forbiddenInternalProxyHeaders {
			if len(r.Header.Values(hdr)) > 0 {
				writeForbidden(w, fmt.Sprintf("proxied forwarding header %s is forbidden on the internal listener", hdr))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RequireInternalRemoteAddrMiddleware enforces that the TCP peer IP (RemoteAddr)
// connecting to the isolated internal listener is a loopback, RFC1918/ULA private,
// or CGNAT/Tailscale (100.64.0.0/10) address.
//
// Why: Defense-in-depth guardrail for wildcard/LAN binds so direct public TCP peers cannot
// reach the internal listener by spoofing Host: 127.0.0.1. It complements (rather than
// replaces) bearer authentication and firewall/NAT isolation on non-loopback interfaces.
func RequireInternalRemoteAddrMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawHost := strings.TrimSpace(r.RemoteAddr)
		if host, _, err := net.SplitHostPort(rawHost); err == nil {
			rawHost = host
		}
		addr, err := netip.ParseAddr(strings.Trim(rawHost, "[]"))
		if err != nil || !netguard.IsInternalListenerIP(addr) {
			writeForbidden(w, "remote address is not permitted on the internal listener")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// InternalExpectedOrigins resolves the strict browser CSRF Origin allowlist for the
// internal listener from explicit allowed_origins or the listener bind address.
func InternalExpectedOrigins(listenAddr string, explicitOrigins []string) ([]string, error) {
	if len(explicitOrigins) > 0 {
		seen := make(map[string]struct{}, len(explicitOrigins))
		out := make([]string, 0, len(explicitOrigins))
		for _, raw := range explicitOrigins {
			norm, err := netguard.InternalStrictOrigin(strings.TrimSpace(raw))
			if err != nil {
				return nil, fmt.Errorf("invalid internal listener allowed_origin %q: %w", raw, err)
			}
			if _, dup := seen[norm]; !dup {
				seen[norm] = struct{}{}
				out = append(out, norm)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return LoopbackExpectedOrigins(listenAddr), nil
	}
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if strings.EqualFold(host, "localhost") {
		return LoopbackExpectedOrigins(listenAddr), nil
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		addr = addr.Unmap().WithZone("")
		//Why: Only collapse standard loopback (127.0.0.1/::1) and wildcard binds to
		// LoopbackExpectedOrigins; other loopback aliases such as 127.0.0.2 must pin
		// their exact IP:port origin so browser/CSRF checks do not reject them.
		if isDefaultLoopbackAddr(addr) || addr.IsUnspecified() {
			return LoopbackExpectedOrigins(listenAddr), nil
		}
		host = addr.String()
	}
	if port == "80" {
		if strings.Contains(host, ":") {
			return []string{"http://[" + host + "]"}, nil
		}
		return []string{"http://" + host}, nil
	}
	return []string{"http://" + net.JoinHostPort(host, port)}, nil
}

func isDefaultLoopbackAddr(addr netip.Addr) bool {
	return addr == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || addr == netip.IPv6Loopback()
}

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
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/netguard"
)

const (
	minStaticBearerTokenLen      = 32
	internalBearerRateLimitMax   = 20
	internalBearerRateWindow     = time.Minute
	internalBearerRetryAfterSecs = "60"
)

var forbiddenInternalProxyHeaders = []string{
	"CF-Connecting-IP",
	"CF-Connecting-IPv6",
	"True-Client-IP",
	"X-Client-IP",
	"X-Real-IP",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"Forwarded",
}

// StaticBearerVerifier validates requests against a single constant-time static Bearer token
// for the isolated internal listener.
type StaticBearerVerifier struct {
	tokenHash      [32]byte
	clientID       string
	mu             sync.Mutex
	failedAttempts map[string][]time.Time
	nowFunc        func() time.Time
}

// NewStaticBearerVerifier constructs a fail-closed static Bearer token verifier.
// It enforces a >= 32-byte printable non-whitespace ASCII token so weak secrets
// or characters unreachable via Authorization: Bearer are rejected at startup.
func NewStaticBearerVerifier(token, clientID string) (*StaticBearerVerifier, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil, errors.New("static bearer token cannot be empty")
	}
	if len(trimmed) < minStaticBearerTokenLen {
		return nil, fmt.Errorf("static bearer token must be at least %d bytes", minStaticBearerTokenLen)
	}
	//Why: Reject whitespace, control characters, and non-ASCII bytes at startup so a
	// misconfigured env var cannot pass startup while permanently failing ParseBearerAuthorization.
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7f {
			return nil, errors.New("static bearer token must contain only printable non-whitespace ASCII characters")
		}
	}
	return &StaticBearerVerifier{
		tokenHash:      sha256.Sum256([]byte(trimmed)),
		clientID:       strings.TrimSpace(clientID),
		failedAttempts: make(map[string][]time.Time),
		nowFunc:        time.Now,
	}, nil
}

func (v *StaticBearerVerifier) now() time.Time {
	nowFn := v.nowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	return nowFn()
}

func (v *StaticBearerVerifier) isAuthRateLimited(ip string) bool {
	now := v.now()
	cutoff := now.Add(-internalBearerRateWindow)
	v.mu.Lock()
	defer v.mu.Unlock()
	kept := filterTimestampsAfter(v.failedAttempts[ip], cutoff)
	if len(kept) == 0 {
		delete(v.failedAttempts, ip)
		return false
	}
	v.failedAttempts[ip] = kept
	return len(kept) >= internalBearerRateLimitMax
}

func (v *StaticBearerVerifier) recordFailedAuthAttempt(ip string) bool {
	now := v.now()
	cutoff := now.Add(-internalBearerRateWindow)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failedAttempts == nil {
		v.failedAttempts = make(map[string][]time.Time)
	}
	kept := filterTimestampsAfter(v.failedAttempts[ip], cutoff)
	if len(kept) == 0 {
		delete(v.failedAttempts, ip)
	} else {
		v.failedAttempts[ip] = kept
	}
	if len(kept) >= internalBearerRateLimitMax {
		return true
	}
	//Why: Only record failed attempts (never valid requests) so concurrent valid bursts
	// from one IP cannot exhaust failure slots and trigger spurious 429 responses.
	recordBoundedIPFailureLocked(v.failedAttempts, ip, now, cutoff)
	return false
}

func (v *StaticBearerVerifier) clearFailedAuthAttempts(ip string) {
	v.mu.Lock()
	delete(v.failedAttempts, ip)
	v.mu.Unlock()
}

func extractInternalRemoteIP(remoteAddr string) string {
	rawHost := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(rawHost); err == nil {
		rawHost = host
	}
	rawHost = strings.Trim(rawHost, "[]")
	if addr, err := netip.ParseAddr(rawHost); err == nil {
		return addr.Unmap().WithZone("").String()
	}
	if rawHost == "" {
		return "unknown"
	}
	return rawHost
}

// Middleware enforces a single valid Authorization: Bearer <token> header using
// bounded per-IP brute-force throttling and constant-time SHA-256 comparison,
// attaching ProvenanceBearer (and optional client_id).
func (v *StaticBearerVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerIP := extractInternalRemoteIP(r.RemoteAddr)
		if v.isAuthRateLimited(peerIP) {
			w.Header().Set("Retry-After", internalBearerRetryAfterSecs)
			http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
			return
		}
		tok, present, valid := ParseBearerAuthorization(r)
		if !present || !valid {
			if v.recordFailedAuthAttempt(peerIP) {
				w.Header().Set("Retry-After", internalBearerRetryAfterSecs)
				http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
				return
			}
			writeUnauthorized(w, "", "missing or invalid Authorization header")
			return
		}
		//Why: Compare fixed-length SHA-256 digests so subtle.ConstantTimeCompare cannot
		// return early on length mismatch and leak token length (matching constantTimeSecretEqual).
		gotHash := sha256.Sum256([]byte(tok))
		if subtle.ConstantTimeCompare(gotHash[:], v.tokenHash[:]) != 1 {
			if v.recordFailedAuthAttempt(peerIP) {
				w.Header().Set("Retry-After", internalBearerRetryAfterSecs)
				http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
				return
			}
			writeUnauthorized(w, "", "invalid Bearer token")
			return
		}
		v.clearFailedAuthAttempts(peerIP)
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

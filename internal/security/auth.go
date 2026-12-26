package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	cfAccessHeader           = "Cf-Access-Jwt-Assertion"
	cfAccessCookie           = "CF_Authorization"
	bearerPrefix             = "Bearer "
	wellKnownOAuthPR         = "/.well-known/oauth-protected-resource"
	googleIssuerURL          = "https://accounts.google.com"
	googleTokenInfoURL       = "https://oauth2.googleapis.com/tokeninfo"
	defaultOpaqueCacheTTL    = time.Minute
	maxOpaqueCacheTTL        = 5 * time.Minute
	maxOpaqueCacheEntries    = 256
	maxOAuthRespBytes        = 64 * 1024
	maxJWKSRefreshCooldown   = 5 * time.Second
	opaqueRateLimitWindow    = time.Minute
	opaqueRateLimitPerWindow = 30
	maxOpaqueRateLimitKeys   = 1024
)

var (
	errIdentityForbidden = errors.New("authenticated identity is not in allowed_subjects or allowed_emails")
	errOpaqueRateLimited = errors.New("too many uncached opaque token verification requests")
)

type authClientIPContextKey struct{}

type bearerAuthContextKey struct{}

// WithBearerAuthenticated marks ctx as authenticated via an HTTP Authorization Bearer token.
func WithBearerAuthenticated(ctx context.Context) context.Context {
	return context.WithValue(ctx, bearerAuthContextKey{}, true)
}

// IsBearerAuthenticated reports whether ctx was authenticated via an HTTP Authorization Bearer token.
func IsBearerAuthenticated(ctx context.Context) bool {
	if ok, _ := ctx.Value(bearerAuthContextKey{}).(bool); ok {
		return true
	}
	prov, present := ProvenanceFromContext(ctx)
	return present && prov == ProvenanceBearer
}

func withAuthClientIP(ctx context.Context, ip string) context.Context {
	if strings.TrimSpace(ip) == "" {
		return ctx
	}
	return context.WithValue(ctx, authClientIPContextKey{}, strings.TrimSpace(ip))
}

func authClientIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(authClientIPContextKey{}).(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return "global"
}

func requestRemoteIP(r *http.Request) string {
	if r == nil {
		return "global"
	}
	addr := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(addr); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	if addr != "" {
		return addr
	}
	return "global"
}

// HTTPMiddleware is implemented by authentication verifiers to protect HTTP handlers.
type HTTPMiddleware interface {
	Middleware(next http.Handler) http.Handler
}

// BearerVerifier validates OAuth 2.0 Bearer access tokens and exposes its RFC 9728 metadata URL.
type BearerVerifier interface {
	HTTPMiddleware
	VerifyToken(ctx context.Context, rawToken string) error
	ResourceMetadataURL() string
}

// ClientIDBearerVerifier is optionally implemented by BearerVerifier implementations
// (such as BuiltinOAuthServer) that extract an authenticated OAuth client_id during verification.
type ClientIDBearerVerifier interface {
	VerifyTokenWithClientID(ctx context.Context, rawToken string) (string, error)
}

// MultiAuthVerifier supports both Cloudflare Access and OAuth 2.0 Bearer tokens on the same endpoint.
type MultiAuthVerifier struct {
	cf              *CFJWTVerifier
	oauth           BearerVerifier
	resourceMetaURL string
}

// NewMultiAuthVerifier constructs a combined Cloudflare Access + OAuth 2.0 verifier.
func NewMultiAuthVerifier(cf *CFJWTVerifier, oauth BearerVerifier) (*MultiAuthVerifier, error) {
	if cf == nil || oauth == nil {
		return nil, errors.New("both cf and oauth verifiers are required")
	}
	return &MultiAuthVerifier{
		cf:              cf,
		oauth:           oauth,
		resourceMetaURL: oauth.ResourceMetadataURL(),
	}, nil
}

// Middleware enforces the 4-branch authentication priority matrix:
//  1. Single valid Authorization Bearer -> ProvenanceBearer
//  2. Invalid, malformed, or duplicate Authorization -> 401 (no Cookie/CF fallback)
//  3. Valid Cloudflare Access JWT -> ProvenanceBrowserSession (or ProvenanceEdgeServiceToken
//     only when allow_service_token_csrf_bypass + allowlist match and no session/CF cookies exist)
//  4. Missing/invalid credentials -> 401
func (m *MultiAuthVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearerToken, authPresent, authValid := ParseBearerAuthorization(r)
		if authPresent {
			if !authValid {
				writeUnauthorized(w, m.resourceMetaURL, "invalid Authorization header")
				return
			}
			m.serveBearerAuth(w, r, bearerToken, next)
			return
		}
		if !hasCFCredential(r) {
			writeUnauthorized(w, m.resourceMetaURL, "missing authentication credentials")
			return
		}
		prov, err := m.cf.VerifyRequest(r)
		if err != nil {
			writeUnauthorized(w, m.resourceMetaURL, "invalid Cloudflare Access JWT")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithProvenance(r.Context(), prov)))
	})
}

func (m *MultiAuthVerifier) serveBearerAuth(w http.ResponseWriter, r *http.Request, bearerToken string, next http.Handler) {
	if cv, ok := m.oauth.(ClientIDBearerVerifier); ok {
		clientID, err := cv.VerifyTokenWithClientID(r.Context(), bearerToken)
		if err != nil {
			if errors.Is(err, errIdentityForbidden) {
				writeForbidden(w, err.Error())
				return
			}
			writeUnauthorized(w, m.resourceMetaURL, "invalid Bearer access token")
			return
		}
		ctx := WithProvenance(WithBearerAuthenticated(r.Context()), ProvenanceBearer)
		if clientID != "" {
			slog.Info("built-in oauth request authenticated",
				"client_id", clientID,
				"method", r.Method,
				"path", r.URL.Path,
			)
			ctx = WithOAuthClientID(ctx, clientID)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
		return
	}
	clientIP := requestRemoteIP(r)
	if ipr, ok := m.oauth.(interface{ resolveClientIP(*http.Request) string }); ok {
		clientIP = ipr.resolveClientIP(r)
	}
	verifyCtx := withAuthClientIP(r.Context(), clientIP)
	if err := m.oauth.VerifyToken(verifyCtx, bearerToken); err != nil {
		if errors.Is(err, errOpaqueRateLimited) {
			writeTooManyRequests(w, err.Error())
			return
		}
		if errors.Is(err, errIdentityForbidden) {
			writeForbidden(w, err.Error())
			return
		}
		writeUnauthorized(w, m.resourceMetaURL, "invalid Bearer access token")
		return
	}
	next.ServeHTTP(w, r.WithContext(WithProvenance(WithBearerAuthenticated(r.Context()), ProvenanceBearer)))
}

func writeUnauthorized(w http.ResponseWriter, resourceMetaURL, msg string) {
	if resourceMetaURL != "" {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s"`, resourceMetaURL))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeForbidden(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeTooManyRequests(w http.ResponseWriter, msg string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(opaqueRateLimitWindow.Seconds())))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

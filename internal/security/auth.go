package security

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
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
	ok, _ := ctx.Value(bearerAuthContextKey{}).(bool)
	return ok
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

func jwksRefreshCooldown(interval time.Duration) time.Duration {
	if interval <= 0 {
		return maxJWKSRefreshCooldown
	}
	half := interval / 2
	if half < maxJWKSRefreshCooldown {
		return half
	}
	return maxJWKSRefreshCooldown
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

// AuthOptions configures the Cloudflare Access JWT middleware.
type AuthOptions struct {
	LocalDevBypass      bool
	TeamDomain          string
	Audience            string
	ClockSkew           time.Duration
	JWKSRefreshInterval time.Duration
	HTTPClient          *http.Client
	Now                 func() time.Time
}

// OAuthOptions configures external OAuth 2.0 / OIDC Protected Resource token validation,
// supporting both JWT access tokens (RS256/ES256 via JWKS) and opaque access tokens
// (e.g. Google OAuth ya29.xxx via userinfo/tokeninfo).
type OAuthOptions struct {
	LocalDevBypass      bool
	PublicURL           string
	Issuer              string
	JWKSURL             string
	UserInfoURL         string
	TokenInfoURL        string
	OpaqueTokenMode     string
	OpaqueCacheTTL      time.Duration
	Audience            string
	AllowedSubjects     []string
	AllowedEmails       []string
	ClockSkew           time.Duration
	JWKSRefreshInterval time.Duration
	TrustedProxies      []string
	ClientIPHeader      string
	HTTPClient          *http.Client
	Now                 func() time.Time
}

// CFJWTVerifier verifies Cloudflare Access RS256 JWTs against the team JWKS endpoint.
type CFJWTVerifier struct {
	opts               AuthOptions
	certsURL           string
	issuer             string
	nowFunc            func() time.Time
	client             *http.Client
	mu                 sync.RWMutex
	keys               map[string]any
	fetchedAt          time.Time
	refreshMu          sync.Mutex
	lastRefreshAttempt time.Time
}

type opaqueCacheEntry struct {
	allowed   bool
	expiresAt time.Time
}

// OAuthVerifier verifies external OAuth 2.0 / OIDC Bearer tokens (RS256/ES256 JWTs via JWKS
// and opaque access tokens via OIDC userinfo/tokeninfo) with single-owner allowlisting.
type OAuthVerifier struct {
	opts               OAuthOptions
	issuer             string
	resourceMetaURL    string
	jwksURL            string
	userInfoURL        string
	tokenInfoURL       string
	opaqueMode         string
	opaqueCacheTTL     time.Duration
	allowedSubjects    map[string]struct{}
	allowedEmails      map[string]struct{}
	nowFunc            func() time.Time
	client             *http.Client
	ipResolver         *ClientIPResolver
	mu                 sync.RWMutex
	discoveredJWKS     string
	discoveredUserInfo string
	keys               map[string]any
	fetchedAt          time.Time
	refreshMu          sync.Mutex
	lastRefreshAttempt time.Time
	opaqueMu           sync.RWMutex
	opaqueCache        map[[32]byte]opaqueCacheEntry
	opaqueRLMu         sync.Mutex
	opaqueAttempts     map[string][]time.Time
}

// MultiAuthVerifier supports both Cloudflare Access and OAuth 2.0 Bearer tokens on the same endpoint.
type MultiAuthVerifier struct {
	cf              *CFJWTVerifier
	oauth           BearerVerifier
	resourceMetaURL string
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type oidcMetadata struct {
	JWKSURI          string `json:"jwks_uri"`
	UserInfoEndpoint string `json:"userinfo_endpoint"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	var bv bool
	if err := json.Unmarshal(data, &bv); err == nil {
		*b = flexBool(bv)
		return nil
	}
	var sv string
	if err := json.Unmarshal(data, &sv); err == nil {
		switch strings.ToLower(strings.TrimSpace(sv)) {
		case "true", "1":
			*b = true
			return nil
		case "false", "0", "":
			*b = false
			return nil
		}
	}
	return fmt.Errorf("invalid boolean value: %s", string(data))
}

type jwtClaims struct {
	Iss           string          `json:"iss"`
	Sub           string          `json:"sub"`
	Email         string          `json:"email"`
	EmailVerified *flexBool       `json:"email_verified"`
	Aud           json.RawMessage `json:"aud"`
	Exp           int64           `json:"exp"`
	Nbf           int64           `json:"nbf"`
}

type userInfoResponse struct {
	Sub           string    `json:"sub"`
	Email         string    `json:"email"`
	EmailVerified *flexBool `json:"email_verified"`
}

type tokenInfoResponse struct {
	Aud           json.RawMessage `json:"aud"`
	Azp           string          `json:"azp"`
	Sub           string          `json:"sub"`
	Email         string          `json:"email"`
	EmailVerified *flexBool       `json:"email_verified"`
	Exp           json.RawMessage `json:"exp"`
	ExpiresIn     json.RawMessage `json:"expires_in"`
}

// NewCFJWTVerifier constructs a Cloudflare Access JWT verifier.
func NewCFJWTVerifier(opts AuthOptions) (*CFJWTVerifier, error) {
	if opts.ClockSkew < 0 {
		opts.ClockSkew = 0
	}
	if opts.JWKSRefreshInterval <= 0 {
		opts.JWKSRefreshInterval = time.Hour
	}
	client := newNoRedirectAuthClient(opts.HTTPClient)
	nowFunc := opts.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}

	issuer := strings.TrimRight(strings.TrimSpace(opts.TeamDomain), "/")
	if !opts.LocalDevBypass {
		if issuer == "" || strings.TrimSpace(opts.Audience) == "" {
			return nil, errors.New("team_domain and audience are required when local_dev_bypass is false")
		}
	}

	return &CFJWTVerifier{
		opts:     opts,
		certsURL: issuer + "/cdn-cgi/access/certs",
		issuer:   issuer,
		nowFunc:  nowFunc,
		client:   client,
		keys:     make(map[string]any),
	}, nil
}

// Middleware enforces Cloudflare Access JWT authentication on incoming HTTP requests.
func (v *CFJWTVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v.opts.LocalDevBypass {
			next.ServeHTTP(w, r)
			return
		}
		token := extractCFToken(r)
		if token == "" {
			writeUnauthorized(w, "", "missing Cloudflare Access JWT")
			return
		}
		if err := v.VerifyToken(r.Context(), token); err != nil {
			writeUnauthorized(w, "", "invalid Cloudflare Access JWT")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// NewOAuthVerifier constructs an external OAuth 2.0 / OIDC Bearer token verifier.
func NewOAuthVerifier(opts OAuthOptions) (*OAuthVerifier, error) {
	if opts.ClockSkew < 0 {
		opts.ClockSkew = 0
	}
	if opts.JWKSRefreshInterval <= 0 {
		opts.JWKSRefreshInterval = time.Hour
	}
	client := newNoRedirectAuthClient(opts.HTTPClient)
	nowFunc := opts.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}

	issuer := strings.TrimRight(strings.TrimSpace(opts.Issuer), "/")
	publicURL := strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	jwksURL := strings.TrimSpace(opts.JWKSURL)
	userInfoURL := strings.TrimSpace(opts.UserInfoURL)
	tokenInfoURL := strings.TrimSpace(opts.TokenInfoURL)

	opaqueMode := strings.ToLower(strings.TrimSpace(opts.OpaqueTokenMode))
	if opaqueMode == "" {
		opaqueMode = "auto"
	}
	switch opaqueMode {
	case "auto", "userinfo", "off":
	default:
		return nil, fmt.Errorf("invalid opaque_token_mode %q (must be auto, userinfo, or off)", opts.OpaqueTokenMode)
	}

	opaqueCacheTTL := opts.OpaqueCacheTTL
	if opaqueCacheTTL <= 0 {
		opaqueCacheTTL = defaultOpaqueCacheTTL
	}
	if opaqueCacheTTL > maxOpaqueCacheTTL {
		opaqueCacheTTL = maxOpaqueCacheTTL
	}

	// Auto-enable Google tokeninfo audience validation to prevent Confused Deputy reuse
	// of Google opaque access tokens issued for other OAuth clients.
	if tokenInfoURL == "" && strings.EqualFold(issuer, googleIssuerURL) {
		tokenInfoURL = googleTokenInfoURL
	}
	if !opts.LocalDevBypass && opaqueMode == "userinfo" && tokenInfoURL == "" {
		return nil, errors.New("opaque_token_mode=userinfo requires tokeninfo_url so opaque access tokens can be validated against the configured audience")
	}

	subjects := make(map[string]struct{}, len(opts.AllowedSubjects))
	for _, s := range opts.AllowedSubjects {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			subjects[trimmed] = struct{}{}
		}
	}
	emails := make(map[string]struct{}, len(opts.AllowedEmails))
	for _, e := range opts.AllowedEmails {
		if trimmed := strings.ToLower(strings.TrimSpace(e)); trimmed != "" {
			emails[trimmed] = struct{}{}
		}
	}

	if !opts.LocalDevBypass {
		if publicURL == "" || issuer == "" || strings.TrimSpace(opts.Audience) == "" {
			return nil, errors.New("public_url, issuer, and audience are required when external oauth auth is enabled")
		}
		if len(subjects) == 0 && len(emails) == 0 {
			return nil, errors.New("at least one allowed_subjects or allowed_emails entry is required when external oauth auth is enabled")
		}
	}

	ipResolver, err := NewClientIPResolver(opts.TrustedProxies, opts.ClientIPHeader)
	if err != nil {
		return nil, fmt.Errorf("invalid trusted_proxies/client_ip_header: %w", err)
	}

	metaURL := ""
	if publicURL != "" {
		metaURL = publicURL + wellKnownOAuthPR
	}

	return &OAuthVerifier{
		opts:            opts,
		issuer:          issuer,
		resourceMetaURL: metaURL,
		jwksURL:         jwksURL,
		userInfoURL:     userInfoURL,
		tokenInfoURL:    tokenInfoURL,
		opaqueMode:      opaqueMode,
		opaqueCacheTTL:  opaqueCacheTTL,
		allowedSubjects: subjects,
		allowedEmails:   emails,
		nowFunc:         nowFunc,
		client:          client,
		ipResolver:      ipResolver,
		keys:            make(map[string]any),
		opaqueCache:     make(map[[32]byte]opaqueCacheEntry),
		opaqueAttempts:  make(map[string][]time.Time),
	}, nil
}

// ResourceMetadataURL returns the RFC 9728 Protected Resource Metadata URL advertised in 401 challenges.
func (v *OAuthVerifier) ResourceMetadataURL() string {
	return v.resourceMetaURL
}

func (v *OAuthVerifier) resolveClientIP(r *http.Request) string {
	if v != nil && v.ipResolver != nil {
		if ip := strings.TrimSpace(v.ipResolver.ClientIP(r)); ip != "" {
			return ip
		}
	}
	return requestRemoteIP(r)
}

// Middleware enforces OAuth 2.0 Bearer authentication with RFC 9728 WWW-Authenticate challenges.
func (v *OAuthVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v.opts.LocalDevBypass {
			next.ServeHTTP(w, r)
			return
		}
		token := extractBearerToken(r)
		if token == "" {
			writeUnauthorized(w, v.resourceMetaURL, "missing Bearer access token")
			return
		}
		verifyCtx := withAuthClientIP(r.Context(), v.resolveClientIP(r))
		if err := v.VerifyToken(verifyCtx, token); err != nil {
			if errors.Is(err, errOpaqueRateLimited) {
				writeTooManyRequests(w, err.Error())
				return
			}
			if errors.Is(err, errIdentityForbidden) {
				writeForbidden(w, err.Error())
				return
			}
			writeUnauthorized(w, v.resourceMetaURL, "invalid Bearer access token")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithBearerAuthenticated(r.Context())))
	})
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

// Middleware accepts either a valid Cloudflare Access JWT or a valid OAuth 2.0 Bearer token.
func (m *MultiAuthVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfToken := extractCFToken(r)
		if cfToken != "" {
			if err := m.cf.VerifyToken(r.Context(), cfToken); err == nil {
				next.ServeHTTP(w, r)
				return
			}
			// In auth.mode=both an invalid/stale CF cookie or header must not block a
			// valid OAuth Bearer token carried on the same request; fall through below.
		}
		if bearerToken := extractBearerToken(r); bearerToken != "" {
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
				ctx := WithBearerAuthenticated(r.Context())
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
			next.ServeHTTP(w, r.WithContext(WithBearerAuthenticated(r.Context())))
			return
		}
		if cfToken != "" {
			writeUnauthorized(w, m.resourceMetaURL, "invalid Cloudflare Access JWT")
			return
		}
		writeUnauthorized(w, m.resourceMetaURL, "missing authentication credentials")
	})
}

func extractCFToken(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get(cfAccessHeader)); h != "" {
		return h
	}
	if c, err := r.Cookie(cfAccessCookie); err == nil {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func extractBearerToken(r *http.Request) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) <= len(bearerPrefix) {
		return ""
	}
	if !strings.EqualFold(authz[:len(bearerPrefix)], bearerPrefix) {
		return ""
	}
	return strings.TrimSpace(authz[len(bearerPrefix):])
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

// VerifyToken validates Cloudflare Access JWT structure, RS256 signature via JWKS, iss, aud, exp, and nbf.
func (v *CFJWTVerifier) VerifyToken(ctx context.Context, rawToken string) error {
	_, err := verifyJWTWithCache(
		ctx,
		rawToken,
		v.issuer,
		v.opts.Audience,
		v.opts.ClockSkew,
		v.nowFunc,
		func(ctx context.Context, kid string) (any, error) {
			return v.getKey(ctx, kid)
		},
	)
	return err
}

// VerifyToken validates external OAuth 2.0 Bearer tokens:
//   - 3-segment JWTs are verified locally via JWKS (RS256/ES256) + iss/aud/exp/nbf + allowlist.
//   - Non-JWT opaque tokens (e.g. Google ya29.xxx) are verified via OIDC userinfo (+ optional tokeninfo aud check)
//     with short-TTL SHA-256-keyed in-memory caching when opaque_token_mode is "auto" or "userinfo".
func (v *OAuthVerifier) VerifyToken(ctx context.Context, rawToken string) error {
	if strings.Count(rawToken, ".") == 2 {
		claims, err := verifyJWTWithCache(
			ctx,
			rawToken,
			v.issuer,
			v.opts.Audience,
			v.opts.ClockSkew,
			v.nowFunc,
			func(ctx context.Context, kid string) (any, error) {
				return v.getKey(ctx, kid)
			},
		)
		if err != nil {
			return err
		}
		if !v.isIdentityAllowed(claims) {
			return errIdentityForbidden
		}
		return nil
	}

	if v.opaqueMode == "off" {
		return errors.New("malformed jwt (opaque access tokens are disabled)")
	}
	if v.tokenInfoURL == "" {
		return errors.New("opaque access tokens require tokeninfo_url for audience validation")
	}
	return v.verifyOpaqueToken(ctx, rawToken)
}

func (v *OAuthVerifier) verifyOpaqueToken(ctx context.Context, rawToken string) error {
	now := v.nowFunc()
	tokenHash := sha256.Sum256([]byte(rawToken))

	v.opaqueMu.RLock()
	cached, ok := v.opaqueCache[tokenHash]
	v.opaqueMu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		if cached.allowed {
			return nil
		}
		return errIdentityForbidden
	}

	if !v.allowOpaqueLookup(authClientIPFromContext(ctx), now) {
		return errOpaqueRateLimited
	}

	var remainingTTL time.Duration
	var hasRemainingTTL bool
	var tiClaims *jwtClaims

	if v.tokenInfoURL != "" {
		ti, ttl, hasTTL, err := v.verifyOpaqueTokenInfo(ctx, rawToken, now)
		if err != nil {
			return err
		}
		tiClaims = ti
		remainingTTL = ttl
		hasRemainingTTL = hasTTL
	}

	userInfoURL, err := v.resolveUserInfoURL(ctx)
	if err != nil {
		return err
	}
	ui, err := v.fetchUserInfo(ctx, userInfoURL, rawToken)
	if err != nil {
		return err
	}

	claims := &jwtClaims{
		Sub:           ui.Sub,
		Email:         ui.Email,
		EmailVerified: ui.EmailVerified,
	}
	if tiClaims != nil {
		if strings.TrimSpace(claims.Sub) == "" {
			claims.Sub = tiClaims.Sub
		}
		if strings.TrimSpace(claims.Email) == "" {
			claims.Email = tiClaims.Email
		}
		if claims.EmailVerified == nil {
			claims.EmailVerified = tiClaims.EmailVerified
		}
	}

	allowed := v.isIdentityAllowed(claims)

	cacheTTL := v.opaqueCacheTTL
	if hasRemainingTTL && remainingTTL < cacheTTL {
		cacheTTL = remainingTTL
	}
	if cacheTTL > 0 {
		v.putOpaqueCache(tokenHash, opaqueCacheEntry{
			allowed:   allowed,
			expiresAt: now.Add(cacheTTL),
		}, now)
	}

	if !allowed {
		return errIdentityForbidden
	}
	return nil
}

func (v *OAuthVerifier) allowOpaqueLookup(clientIP string, now time.Time) bool {
	if clientIP == "" {
		clientIP = "global"
	}
	v.opaqueRLMu.Lock()
	defer v.opaqueRLMu.Unlock()

	if v.opaqueAttempts == nil {
		v.opaqueAttempts = make(map[string][]time.Time)
	}
	cutoff := now.Add(-opaqueRateLimitWindow)
	existing := v.opaqueAttempts[clientIP]
	kept := existing[:0]
	for _, ts := range existing {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= opaqueRateLimitPerWindow {
		v.opaqueAttempts[clientIP] = kept
		return false
	}
	if len(v.opaqueAttempts) >= maxOpaqueRateLimitKeys && len(kept) == 0 {
		for k, list := range v.opaqueAttempts {
			trimmed := list[:0]
			for _, ts := range list {
				if ts.After(cutoff) {
					trimmed = append(trimmed, ts)
				}
			}
			if len(trimmed) == 0 {
				delete(v.opaqueAttempts, k)
			} else {
				v.opaqueAttempts[k] = trimmed
			}
		}
		if len(v.opaqueAttempts) >= maxOpaqueRateLimitKeys {
			evictOldestBucketLocked(v.opaqueAttempts)
		}
	}
	v.opaqueAttempts[clientIP] = append(kept, now)
	return true
}

func (v *OAuthVerifier) putOpaqueCache(key [32]byte, entry opaqueCacheEntry, now time.Time) {
	v.opaqueMu.Lock()
	defer v.opaqueMu.Unlock()

	if len(v.opaqueCache) >= maxOpaqueCacheEntries {
		for k, e := range v.opaqueCache {
			if !now.Before(e.expiresAt) {
				delete(v.opaqueCache, k)
			}
		}
		if len(v.opaqueCache) >= maxOpaqueCacheEntries {
			var oldestKey [32]byte
			var oldestTime time.Time
			first := true
			for k, e := range v.opaqueCache {
				if first || e.expiresAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.expiresAt
					first = false
				}
			}
			if !first {
				delete(v.opaqueCache, oldestKey)
			}
		}
	}
	v.opaqueCache[key] = entry
}

func (v *OAuthVerifier) noRedirectClient() *http.Client {
	cp := *v.client
	cp.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func (v *OAuthVerifier) verifyOpaqueTokenInfo(ctx context.Context, rawToken string, now time.Time) (*jwtClaims, time.Duration, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.tokenInfoURL, nil)
	if err != nil {
		return nil, 0, false, fmt.Errorf("build tokeninfo request: %w", err)
	}
	// Pass the Bearer token in the Authorization header (never as a URL query parameter)
	// so it is not logged in proxy/access logs.
	req.Header.Set("Authorization", bearerPrefix+rawToken)

	resp, err := v.noRedirectClient().Do(req)
	if err != nil {
		return nil, 0, false, fmt.Errorf("fetch tokeninfo: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, false, fmt.Errorf("tokeninfo rejected token with status %d", resp.StatusCode)
	}

	var ti tokenInfoResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthRespBytes)).Decode(&ti); err != nil {
		return nil, 0, false, fmt.Errorf("decode tokeninfo response: %w", err)
	}

	expectedAud := strings.TrimSpace(v.opts.Audience)
	audOK := audienceMatches(ti.Aud, expectedAud) || strings.TrimSpace(ti.Azp) == expectedAud
	if !audOK {
		return nil, 0, false, errors.New("opaque token audience/azp mismatch")
	}

	var remaining time.Duration
	hasTTL := false
	if expUnix, ok := parseFlexInt64(ti.Exp); ok && expUnix > 0 {
		expTime := time.Unix(expUnix, 0)
		if now.After(expTime.Add(v.opts.ClockSkew)) {
			return nil, 0, false, errors.New("opaque token expired")
		}
		remaining = expTime.Sub(now)
		hasTTL = true
	} else if expIn, ok := parseFlexInt64(ti.ExpiresIn); ok {
		if expIn <= 0 {
			return nil, 0, false, errors.New("opaque token expired")
		}
		remaining = time.Duration(expIn) * time.Second
		hasTTL = true
	}

	return &jwtClaims{
		Sub:           ti.Sub,
		Email:         ti.Email,
		EmailVerified: ti.EmailVerified,
	}, remaining, hasTTL, nil
}

func parseFlexInt64(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var iv int64
	if err := json.Unmarshal(raw, &iv); err == nil {
		return iv, true
	}
	var sv string
	if err := json.Unmarshal(raw, &sv); err == nil {
		if parsed, err := strconv.ParseInt(strings.TrimSpace(sv), 10, 64); err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func (v *OAuthVerifier) fetchUserInfo(ctx context.Context, userInfoURL, rawToken string) (*userInfoResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build userinfo request: %w", err)
	}
	req.Header.Set("Authorization", bearerPrefix+rawToken)

	resp, err := v.noRedirectClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch userinfo: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo rejected token with status %d", resp.StatusCode)
	}

	var ui userInfoResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthRespBytes)).Decode(&ui); err != nil {
		return nil, fmt.Errorf("decode userinfo response: %w", err)
	}
	if strings.TrimSpace(ui.Sub) == "" && strings.TrimSpace(ui.Email) == "" {
		return nil, errors.New("userinfo response contained neither sub nor email")
	}
	return &ui, nil
}

func (v *OAuthVerifier) resolveUserInfoURL(ctx context.Context) (string, error) {
	if v.userInfoURL != "" {
		return v.userInfoURL, nil
	}
	v.mu.RLock()
	cached := v.discoveredUserInfo
	v.mu.RUnlock()
	if cached != "" {
		return cached, nil
	}

	if err := v.discoverOIDCMetadata(ctx); err != nil {
		return "", err
	}
	v.mu.RLock()
	resolved := v.discoveredUserInfo
	v.mu.RUnlock()
	if resolved == "" {
		return "", errors.New("userinfo_endpoint not found in issuer discovery metadata")
	}
	return resolved, nil
}

func (v *OAuthVerifier) isIdentityAllowed(claims *jwtClaims) bool {
	if sub := strings.TrimSpace(claims.Sub); sub != "" {
		if _, ok := v.allowedSubjects[sub]; ok {
			return true
		}
	}
	if email := strings.ToLower(strings.TrimSpace(claims.Email)); email != "" {
		if claims.EmailVerified == nil || !bool(*claims.EmailVerified) {
			return false
		}
		if _, ok := v.allowedEmails[email]; ok {
			return true
		}
	}
	return false
}

func verifyJWTWithCache(
	ctx context.Context,
	rawToken, expectedIssuer, expectedAudience string,
	skew time.Duration,
	nowFunc func() time.Time,
	getKeyFn func(context.Context, string) (any, error),
) (*jwtClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("unmarshal header: %w", err)
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return nil, fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}
	if hdr.Kid == "" {
		return nil, errors.New("jwt missing kid")
	}

	pubKey, err := getKeyFn(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))

	switch hdr.Alg {
	case "RS256":
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("jwt alg RS256 does not match jwk key type")
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sigBytes); err != nil {
			return nil, fmt.Errorf("invalid jwt signature: %w", err)
		}
	case "ES256":
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			return nil, errors.New("jwt alg ES256 does not match jwk key type")
		}
		if len(sigBytes) != 64 {
			return nil, errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sigBytes[:32])
		s := new(big.Int).SetBytes(sigBytes[32:])
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return nil, errors.New("invalid jwt signature")
		}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}

	if strings.TrimRight(claims.Iss, "/") != expectedIssuer {
		return nil, fmt.Errorf("jwt issuer mismatch: got %q", claims.Iss)
	}
	if !audienceMatches(claims.Aud, expectedAudience) {
		return nil, errors.New("jwt audience mismatch")
	}

	now := nowFunc()
	if claims.Exp == 0 || now.After(time.Unix(claims.Exp, 0).Add(skew)) {
		return nil, errors.New("jwt expired")
	}
	if claims.Nbf != 0 && now.Add(skew).Before(time.Unix(claims.Nbf, 0)) {
		return nil, errors.New("jwt not yet valid")
	}

	return &claims, nil
}

func audienceMatches(raw json.RawMessage, expected string) bool {
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == expected
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		for _, a := range multi {
			if a == expected {
				return true
			}
		}
	}
	return false
}

func (v *CFJWTVerifier) getKey(ctx context.Context, kid string) (any, error) {
	v.mu.RLock()
	key, ok := v.keys[kid]
	hasFetched := !v.fetchedAt.IsZero()
	age := v.nowFunc().Sub(v.fetchedAt)
	v.mu.RUnlock()
	if ok && hasFetched && age < v.opts.JWKSRefreshInterval {
		return key, nil
	}

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now := v.nowFunc()
	v.mu.RLock()
	key, ok = v.keys[kid]
	hasFetched = !v.fetchedAt.IsZero()
	age = now.Sub(v.fetchedAt)
	v.mu.RUnlock()
	if ok && hasFetched && age < v.opts.JWKSRefreshInterval {
		return key, nil
	}
	// Coalesce all JWKS refresh triggers (both unknown-kid misses and stale-cache retries)
	// within the cooldown window to prevent unauthenticated outbound JWKS amplification.
	if !v.lastRefreshAttempt.IsZero() && now.Sub(v.lastRefreshAttempt) < jwksRefreshCooldown(v.opts.JWKSRefreshInterval) {
		if ok {
			maxStale := 2 * v.opts.JWKSRefreshInterval
			if hasFetched && age <= maxStale {
				return key, nil
			}
			return nil, fmt.Errorf("jwks key %q is stale and refresh is in cooldown", kid)
		}
		return nil, fmt.Errorf("jwks key %q not found", kid)
	}
	v.lastRefreshAttempt = now

	if err := v.refreshJWKS(ctx); err != nil {
		// Allow brief stale-key fallback during transient JWKS outages, then fail closed.
		maxStale := 2 * v.opts.JWKSRefreshInterval
		if ok && hasFetched && age <= maxStale {
			return key, nil
		}
		return nil, err
	}

	v.mu.RLock()
	key, ok = v.keys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("jwks key %q not found", kid)
	}
	return key, nil
}

func (v *CFJWTVerifier) refreshJWKS(ctx context.Context) error {
	parsed, err := fetchJWKSKeys(ctx, v.client, v.certsURL)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = v.nowFunc()
	v.mu.Unlock()
	return nil
}

func (v *OAuthVerifier) getKey(ctx context.Context, kid string) (any, error) {
	v.mu.RLock()
	key, ok := v.keys[kid]
	hasFetched := !v.fetchedAt.IsZero()
	age := v.nowFunc().Sub(v.fetchedAt)
	v.mu.RUnlock()
	if ok && hasFetched && age < v.opts.JWKSRefreshInterval {
		return key, nil
	}

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now := v.nowFunc()
	v.mu.RLock()
	key, ok = v.keys[kid]
	hasFetched = !v.fetchedAt.IsZero()
	age = now.Sub(v.fetchedAt)
	v.mu.RUnlock()
	if ok && hasFetched && age < v.opts.JWKSRefreshInterval {
		return key, nil
	}
	// Coalesce all JWKS refresh triggers (both unknown-kid misses and stale-cache retries)
	// within the cooldown window to prevent unauthenticated outbound JWKS amplification.
	if !v.lastRefreshAttempt.IsZero() && now.Sub(v.lastRefreshAttempt) < jwksRefreshCooldown(v.opts.JWKSRefreshInterval) {
		if ok {
			maxStale := 2 * v.opts.JWKSRefreshInterval
			if hasFetched && age <= maxStale {
				return key, nil
			}
			return nil, fmt.Errorf("jwks key %q is stale and refresh is in cooldown", kid)
		}
		return nil, fmt.Errorf("jwks key %q not found", kid)
	}
	v.lastRefreshAttempt = now

	if err := v.refreshJWKS(ctx); err != nil {
		maxStale := 2 * v.opts.JWKSRefreshInterval
		if ok && hasFetched && age <= maxStale {
			return key, nil
		}
		return nil, err
	}

	v.mu.RLock()
	key, ok = v.keys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("jwks key %q not found", kid)
	}
	return key, nil
}

func (v *OAuthVerifier) refreshJWKS(ctx context.Context) error {
	jwksURL, err := v.resolveJWKSURL(ctx)
	if err != nil {
		return err
	}
	parsed, err := fetchJWKSKeys(ctx, v.client, jwksURL)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = v.nowFunc()
	v.mu.Unlock()
	return nil
}

func (v *OAuthVerifier) resolveJWKSURL(ctx context.Context) (string, error) {
	if v.jwksURL != "" {
		return v.jwksURL, nil
	}
	v.mu.RLock()
	cached := v.discoveredJWKS
	v.mu.RUnlock()
	if cached != "" {
		return cached, nil
	}

	if err := v.discoverOIDCMetadata(ctx); err != nil {
		return "", fmt.Errorf("discover oauth jwks_uri: %w", err)
	}
	v.mu.RLock()
	resolved := v.discoveredJWKS
	v.mu.RUnlock()
	if resolved == "" {
		return "", errors.New("discover oauth jwks_uri: jwks_uri not found in issuer discovery metadata")
	}
	return resolved, nil
}

func (v *OAuthVerifier) discoverOIDCMetadata(ctx context.Context) error {
	candidates := []string{
		v.issuer + "/.well-known/openid-configuration",
		v.issuer + "/.well-known/oauth-authorization-server",
	}
	var (
		foundJWKS string
		foundUI   string
		lastErr   error
	)
	for _, metaURL := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := v.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var meta oidcMetadata
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthRespBytes)).Decode(&meta)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decodeErr != nil {
			lastErr = fmt.Errorf("metadata %s status=%d", metaURL, resp.StatusCode)
			continue
		}

		if foundJWKS == "" {
			if jwks := strings.TrimSpace(meta.JWKSURI); jwks != "" {
				if err := validateDiscoveredJWKSURL(v.issuer, jwks); err != nil {
					lastErr = err
				} else {
					foundJWKS = jwks
				}
			}
		}
		if foundUI == "" {
			if ui := strings.TrimSpace(meta.UserInfoEndpoint); ui != "" {
				if err := validateDiscoveredJWKSURL(v.issuer, ui); err != nil {
					lastErr = err
				} else {
					foundUI = ui
				}
			}
		}
		if foundJWKS != "" && foundUI != "" {
			break
		}
	}
	if foundJWKS != "" || foundUI != "" {
		v.mu.Lock()
		if foundJWKS != "" {
			v.discoveredJWKS = foundJWKS
		}
		if foundUI != "" {
			v.discoveredUserInfo = foundUI
		}
		v.mu.Unlock()
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("required endpoints not found in issuer discovery metadata")
	}
	return lastErr
}

func newNoRedirectAuthClient(base *http.Client) *http.Client {
	var cloned http.Client
	if base != nil {
		cloned = *base
	} else {
		cloned = http.Client{Timeout: 10 * time.Second}
	}
	if cloned.CheckRedirect == nil {
		cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not permitted for auth metadata or JWKS requests")
		}
	}
	return &cloned
}

func fetchJWKSKeys(ctx context.Context, client *http.Client, jwksURL string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build jwks request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch jwks unexpected status %d", resp.StatusCode)
	}

	var payload jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthRespBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	parsed := make(map[string]any, len(payload.Keys))
	for _, k := range payload.Keys {
		if k.Kid == "" {
			continue
		}
		switch k.Kty {
		case "RSA":
			pub, err := parseRSAPublicKey(k.N, k.E)
			if err == nil {
				parsed[k.Kid] = pub
			}
		case "EC":
			if k.Crv == "P-256" {
				pub, err := parseECP256PublicKey(k.X, k.Y)
				if err == nil {
					parsed[k.Kid] = pub
				}
			}
		}
	}
	if len(parsed) == 0 {
		return nil, errors.New("jwks contained no valid RSA or EC P-256 keys")
	}
	return parsed, nil
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, err
	}
	e := 0
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}
	if e <= 0 {
		return nil, errors.New("invalid RSA exponent")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}, nil
}

func parseECP256PublicKey(xStr, yStr string) (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil {
		return nil, err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yStr)
	if err != nil {
		return nil, err
	}
	if len(xBytes) == 0 || len(xBytes) > 32 || len(yBytes) == 0 || len(yBytes) > 32 {
		return nil, errors.New("invalid P-256 coordinate length")
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1+(32-len(xBytes)):33], xBytes)
	copy(uncompressed[33+(32-len(yBytes)):65], yBytes)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, fmt.Errorf("invalid P-256 EC public key: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

func validateDiscoveredJWKSURL(issuer, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("invalid discovered endpoint URL %q", raw)
	}
	if u.User != nil {
		return fmt.Errorf("discovered endpoint URL %q must not contain credentials", raw)
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	// Permit plain HTTP only when both issuer and endpoint are loopback (e.g. unit tests).
	issURL, issErr := url.Parse(issuer)
	if issErr == nil && strings.EqualFold(issURL.Scheme, "http") && strings.EqualFold(u.Scheme, "http") &&
		isLoopbackHost(issURL.Hostname()) && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("discovered endpoint URL %q must use https", raw)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

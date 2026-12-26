package security

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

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
			next.ServeHTTP(w, r.WithContext(WithProvenance(r.Context(), ProvenanceLocalDevBypass)))
			return
		}
		token, present, valid := ParseBearerAuthorization(r)
		if !present {
			writeUnauthorized(w, v.resourceMetaURL, "missing Bearer access token")
			return
		}
		if !valid {
			writeUnauthorized(w, v.resourceMetaURL, "invalid Authorization header")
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
		next.ServeHTTP(w, r.WithContext(WithProvenance(WithBearerAuthenticated(r.Context()), ProvenanceBearer)))
	})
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

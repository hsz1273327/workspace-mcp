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
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	cfAccessHeader   = "Cf-Access-Jwt-Assertion"
	cfAccessCookie   = "CF_Authorization"
	bearerPrefix     = "Bearer "
	wellKnownOAuthPR = "/.well-known/oauth-protected-resource"
)

var errIdentityForbidden = errors.New("authenticated identity is not in allowed_subjects or allowed_emails")

// HTTPMiddleware is implemented by authentication verifiers to protect HTTP handlers.
type HTTPMiddleware interface {
	Middleware(next http.Handler) http.Handler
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

// OAuthOptions configures standard MCP OAuth 2.0 Protected Resource JWT validation.
type OAuthOptions struct {
	LocalDevBypass      bool
	PublicURL           string
	Issuer              string
	JWKSURL             string
	Audience            string
	AllowedSubjects     []string
	AllowedEmails       []string
	ClockSkew           time.Duration
	JWKSRefreshInterval time.Duration
	HTTPClient          *http.Client
	Now                 func() time.Time
}

// CFJWTVerifier verifies Cloudflare Access RS256 JWTs against the team JWKS endpoint.
type CFJWTVerifier struct {
	opts      AuthOptions
	certsURL  string
	issuer    string
	nowFunc   func() time.Time
	client    *http.Client
	mu        sync.RWMutex
	keys      map[string]any
	fetchedAt time.Time
}

// OAuthVerifier verifies standard OAuth 2.0 / OIDC Bearer JWTs (RS256/ES256) with
// optional JWKS auto-discovery and single-owner subject/email allowlisting.
type OAuthVerifier struct {
	opts            OAuthOptions
	issuer          string
	resourceMetaURL string
	jwksURL         string
	allowedSubjects map[string]struct{}
	allowedEmails   map[string]struct{}
	nowFunc         func() time.Time
	client          *http.Client
	mu              sync.RWMutex
	discoveredJWKS  string
	keys            map[string]any
	fetchedAt       time.Time
}

// MultiAuthVerifier supports both Cloudflare Access and OAuth 2.0 Bearer tokens on the same endpoint.
type MultiAuthVerifier struct {
	cf              *CFJWTVerifier
	oauth           *OAuthVerifier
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
	JWKSURI string `json:"jwks_uri"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss           string          `json:"iss"`
	Sub           string          `json:"sub"`
	Email         string          `json:"email"`
	EmailVerified *bool           `json:"email_verified"`
	Aud           json.RawMessage `json:"aud"`
	Exp           int64           `json:"exp"`
	Nbf           int64           `json:"nbf"`
}

// NewCFJWTVerifier constructs a Cloudflare Access JWT verifier.
func NewCFJWTVerifier(opts AuthOptions) (*CFJWTVerifier, error) {
	if opts.ClockSkew < 0 {
		opts.ClockSkew = 0
	}
	if opts.JWKSRefreshInterval <= 0 {
		opts.JWKSRefreshInterval = time.Hour
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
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

// NewOAuthVerifier constructs an OAuth 2.0 Bearer JWT verifier.
func NewOAuthVerifier(opts OAuthOptions) (*OAuthVerifier, error) {
	if opts.ClockSkew < 0 {
		opts.ClockSkew = 0
	}
	if opts.JWKSRefreshInterval <= 0 {
		opts.JWKSRefreshInterval = time.Hour
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	nowFunc := opts.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}

	issuer := strings.TrimRight(strings.TrimSpace(opts.Issuer), "/")
	publicURL := strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	jwksURL := strings.TrimSpace(opts.JWKSURL)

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
			return nil, errors.New("public_url, issuer, and audience are required when oauth auth is enabled")
		}
		if len(subjects) == 0 && len(emails) == 0 {
			return nil, errors.New("at least one allowed_subjects or allowed_emails entry is required when oauth auth is enabled")
		}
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
		allowedSubjects: subjects,
		allowedEmails:   emails,
		nowFunc:         nowFunc,
		client:          client,
		keys:            make(map[string]any),
	}, nil
}

// Middleware enforces OAuth 2.0 Bearer JWT authentication with RFC 9728 WWW-Authenticate challenges.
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
		if err := v.VerifyToken(r.Context(), token); err != nil {
			if errors.Is(err, errIdentityForbidden) {
				writeForbidden(w, err.Error())
				return
			}
			writeUnauthorized(w, v.resourceMetaURL, "invalid Bearer access token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// NewMultiAuthVerifier constructs a combined Cloudflare Access + OAuth 2.0 verifier.
func NewMultiAuthVerifier(cf *CFJWTVerifier, oauth *OAuthVerifier) (*MultiAuthVerifier, error) {
	if cf == nil || oauth == nil {
		return nil, errors.New("both cf and oauth verifiers are required")
	}
	return &MultiAuthVerifier{
		cf:              cf,
		oauth:           oauth,
		resourceMetaURL: oauth.resourceMetaURL,
	}, nil
}

// Middleware accepts either a valid Cloudflare Access JWT or a valid OAuth 2.0 Bearer JWT.
func (m *MultiAuthVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfToken := extractCFToken(r); cfToken != "" {
			if err := m.cf.VerifyToken(r.Context(), cfToken); err != nil {
				writeUnauthorized(w, m.resourceMetaURL, "invalid Cloudflare Access JWT")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if bearerToken := extractBearerToken(r); bearerToken != "" {
			if err := m.oauth.VerifyToken(r.Context(), bearerToken); err != nil {
				if errors.Is(err, errIdentityForbidden) {
					writeForbidden(w, err.Error())
					return
				}
				writeUnauthorized(w, m.resourceMetaURL, "invalid Bearer access token")
				return
			}
			next.ServeHTTP(w, r)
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

// VerifyToken validates OAuth 2.0 Bearer JWT structure, RS256/ES256 signature, iss, aud, exp, nbf,
// and enforces allowed_subjects / allowed_emails identity allowlisting.
func (v *OAuthVerifier) VerifyToken(ctx context.Context, rawToken string) error {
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

func (v *OAuthVerifier) isIdentityAllowed(claims *jwtClaims) bool {
	if sub := strings.TrimSpace(claims.Sub); sub != "" {
		if _, ok := v.allowedSubjects[sub]; ok {
			return true
		}
	}
	if email := strings.ToLower(strings.TrimSpace(claims.Email)); email != "" {
		if claims.EmailVerified == nil || !*claims.EmailVerified {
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

	candidates := []string{
		v.issuer + "/.well-known/openid-configuration",
		v.issuer + "/.well-known/oauth-authorization-server",
	}
	var lastErr error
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
		decodeErr := json.NewDecoder(resp.Body).Decode(&meta)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && decodeErr == nil && strings.TrimSpace(meta.JWKSURI) != "" {
			resolved := strings.TrimSpace(meta.JWKSURI)
			if err := validateDiscoveredJWKSURL(v.issuer, resolved); err != nil {
				lastErr = err
				continue
			}
			v.mu.Lock()
			v.discoveredJWKS = resolved
			v.mu.Unlock()
			return resolved, nil
		}
		lastErr = fmt.Errorf("metadata %s status=%d", metaURL, resp.StatusCode)
	}
	if lastErr == nil {
		lastErr = errors.New("jwks_uri not found in issuer discovery metadata")
	}
	return "", fmt.Errorf("discover oauth jwks_uri: %w", lastErr)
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
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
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
		return fmt.Errorf("invalid discovered jwks_uri %q", raw)
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	// Permit plain HTTP only when both issuer and jwks_uri are loopback (e.g. unit tests).
	issURL, issErr := url.Parse(issuer)
	if issErr == nil && strings.EqualFold(issURL.Scheme, "http") && strings.EqualFold(u.Scheme, "http") &&
		isLoopbackHost(issURL.Hostname()) && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("discovered jwks_uri %q must use https", raw)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

package security

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	cfAccessHeader = "Cf-Access-Jwt-Assertion"
	cfAccessCookie = "CF_Authorization"
)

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

// CFJWTVerifier verifies Cloudflare Access RS256 JWTs against the team JWKS endpoint.
type CFJWTVerifier struct {
	opts      AuthOptions
	certsURL  string
	issuer    string
	nowFunc   func() time.Time
	client    *http.Client
	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Exp int64           `json:"exp"`
	Nbf int64           `json:"nbf"`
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
		keys:     make(map[string]*rsa.PublicKey),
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
			writeUnauthorized(w, "missing Cloudflare Access JWT")
			return
		}
		if err := v.VerifyToken(r.Context(), token); err != nil {
			writeUnauthorized(w, "invalid Cloudflare Access JWT")
			return
		}
		next.ServeHTTP(w, r)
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

func writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// VerifyToken validates JWT structure, RS256 signature via JWKS, iss, aud, exp, and nbf.
func (v *CFJWTVerifier) VerifyToken(ctx context.Context, rawToken string) error {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return errors.New("malformed jwt")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return fmt.Errorf("unmarshal header: %w", err)
	}
	if hdr.Alg != "RS256" {
		return fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}
	if hdr.Kid == "" {
		return errors.New("jwt missing kid")
	}

	pubKey, err := v.getKey(ctx, hdr.Kid)
	if err != nil {
		return err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return fmt.Errorf("invalid jwt signature: %w", err)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode payload: %w", err)
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return fmt.Errorf("unmarshal claims: %w", err)
	}

	if strings.TrimRight(claims.Iss, "/") != v.issuer {
		return fmt.Errorf("jwt issuer mismatch: got %q", claims.Iss)
	}
	if !audienceMatches(claims.Aud, v.opts.Audience) {
		return errors.New("jwt audience mismatch")
	}

	now := v.nowFunc()
	skew := v.opts.ClockSkew
	if claims.Exp == 0 || now.After(time.Unix(claims.Exp, 0).Add(skew)) {
		return errors.New("jwt expired")
	}
	if claims.Nbf != 0 && now.Add(skew).Before(time.Unix(claims.Nbf, 0)) {
		return errors.New("jwt not yet valid")
	}

	return nil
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

func (v *CFJWTVerifier) getKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return fmt.Errorf("build jwks request: %w", err)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch jwks unexpected status %d", resp.StatusCode)
	}

	var payload jwksResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return fmt.Errorf("decode jwks: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey, len(payload.Keys))
	for _, k := range payload.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		pub, err := parseRSAPublicKey(k.N, k.E)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}
	if len(parsed) == 0 {
		return errors.New("jwks contained no valid RSA keys")
	}

	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = v.nowFunc()
	v.mu.Unlock()
	return nil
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

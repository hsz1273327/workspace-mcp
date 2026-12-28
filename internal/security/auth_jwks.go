package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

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

type rawJWKSResponse struct {
	Keys []json.RawMessage `json:"keys"`
}

type oidcMetadata struct {
	JWKSURI          string `json:"jwks_uri"`
	UserInfoEndpoint string `json:"userinfo_endpoint"`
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
	CommonName    string          `json:"common_name"`
	EmailVerified *flexBool       `json:"email_verified"`
	Aud           json.RawMessage `json:"aud"`
	Exp           int64           `json:"exp"`
	Nbf           int64           `json:"nbf"`
}

func verifyJWTWithCache(
	ctx context.Context,
	rawToken, expectedIssuer, expectedAudience string,
	skew time.Duration,
	nowFunc func() time.Time,
	getKeyFn func(context.Context, string) (any, error),
) (*jwtClaims, error) {
	//Why: Parse compact JWS with an explicit asymmetric-only algorithm allowlist
	// via go-jose/v4 so alg:none, HS256 key-confusion, and malformed tokens
	// fail closed before key lookup or cryptographic verification.
	tok, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("parse jwt: %w", err)
	}
	if len(tok.Headers) != 1 {
		return nil, errors.New("malformed jwt headers")
	}
	hdr := tok.Headers[0]
	if _, hasCrit := hdr.ExtraHeaders["crit"]; hasCrit {
		return nil, errors.New("unsupported jwt crit header")
	}
	if hdr.KeyID == "" {
		return nil, errors.New("jwt missing kid")
	}

	pubKey, err := getKeyFn(ctx, hdr.KeyID)
	if err != nil {
		return nil, err
	}

	//Why: Explicitly bind the JWS alg header to the cached public key type
	// before calling go-jose/v4 Claims verification so cross-algorithm key reuse
	// fails closed.
	switch jose.SignatureAlgorithm(hdr.Algorithm) {
	case jose.RS256:
		if _, ok := pubKey.(*rsa.PublicKey); !ok {
			return nil, errors.New("jwt alg RS256 does not match jwk key type")
		}
	case jose.ES256:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			return nil, errors.New("jwt alg ES256 does not match jwk key type")
		}
	default:
		return nil, fmt.Errorf("unsupported jwt alg %q", hdr.Algorithm)
	}

	var claims jwtClaims
	if err := tok.Claims(pubKey, &claims); err != nil {
		return nil, fmt.Errorf("invalid jwt signature: %w", err)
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

	var payload rawJWKSResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthRespBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	parsed := make(map[string]any, len(payload.Keys))
	for _, rawKey := range payload.Keys {
		kid, pub, err := parseJWKPublicKey(rawKey)
		if err != nil {
			continue
		}
		parsed[kid] = pub
	}
	if len(parsed) == 0 {
		return nil, errors.New("jwks contained no valid RSA or EC P-256 keys")
	}
	return parsed, nil
}

// parseJWKPublicKey decodes a single JWK entry via go-jose/v4 and enforces
// workspace-mcp's public-signing-only key policy (RSA 2048..4096-bit per
// jose.MaxRSAModulusBits, or EC P-256).
func parseJWKPublicKey(raw json.RawMessage) (string, any, error) {
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return "", nil, err
	}
	if jwk.KeyID == "" {
		return "", nil, errors.New("jwk missing kid")
	}
	if !jwk.Valid() || !jwk.IsPublic() {
		return "", nil, errors.New("jwk is not a valid public key")
	}
	//Why: Reject encryption-only (use="enc") or non-signature JWKs so they
	// cannot be accepted for JWT signature verification.
	if jwk.Use != "" && jwk.Use != "sig" {
		return "", nil, fmt.Errorf("unsupported jwk use %q", jwk.Use)
	}
	//Why: go-jose/v4 JSONWebKey does not expose RFC 7517 key_ops; decode it
	// explicitly so keys restricted to encryption or non-verify operations
	// cannot be registered for JWT signature verification.
	var jwkMeta struct {
		KeyOps *[]string `json:"key_ops"`
	}
	if err := json.Unmarshal(raw, &jwkMeta); err != nil {
		return "", nil, err
	}
	if jwkMeta.KeyOps != nil {
		hasVerify := false
		for _, op := range *jwkMeta.KeyOps {
			switch op {
			case "verify":
				hasVerify = true
			case "sign":
				// Allow public JWKs that list both sign and verify while still
				// requiring explicit "verify" and rejecting encryption/key-wrap ops.
			default:
				return "", nil, fmt.Errorf("unsupported jwk key_ops entry %q", op)
			}
		}
		if !hasVerify {
			return "", nil, errors.New("jwk key_ops does not permit verify")
		}
	}
	switch pub := jwk.Key.(type) {
	case *rsa.PublicKey:
		if jwk.Algorithm != "" && jwk.Algorithm != string(jose.RS256) {
			return "", nil, fmt.Errorf("unsupported RSA jwk alg %q", jwk.Algorithm)
		}
		if err := validateRSAPublicKey(pub); err != nil {
			return "", nil, err
		}
		return jwk.KeyID, pub, nil
	case *ecdsa.PublicKey:
		if jwk.Algorithm != "" && jwk.Algorithm != string(jose.ES256) {
			return "", nil, fmt.Errorf("unsupported EC jwk alg %q", jwk.Algorithm)
		}
		if pub.Curve != elliptic.P256() {
			return "", nil, errors.New("unsupported EC curve")
		}
		if _, err := pub.ECDH(); err != nil {
			return "", nil, fmt.Errorf("invalid P-256 EC public key: %w", err)
		}
		return jwk.KeyID, pub, nil
	default:
		return "", nil, errors.New("unsupported jwk key type")
	}
}

func validateRSAPublicKey(pub *rsa.PublicKey) error {
	//Why: Bound RSA modulus and exponent sizes from untrusted JWKS payloads to
	// reject weak keys (<2048 bits), oversized DoS keys (>jose.MaxRSAModulusBits,
	// intentionally aligned with go-jose/v4's 4096-bit ceiling rather than mutating
	// its package global or maintaining a hand-rolled JWK fallback), even moduli,
	// and exponents outside crypto/rsa's 3 <= E <= math.MaxInt32 odd contract.
	if pub == nil || pub.N == nil {
		return errors.New("invalid RSA public key")
	}
	if pub.E < 3 || pub.E > math.MaxInt32 || pub.E%2 == 0 {
		return errors.New("invalid RSA exponent")
	}
	bitLen := pub.N.BitLen()
	if bitLen < 2048 || bitLen > jose.MaxRSAModulusBits {
		return fmt.Errorf("invalid RSA modulus size: %d bits", bitLen)
	}
	if pub.N.Bit(0) == 0 {
		return errors.New("invalid RSA modulus: even")
	}
	return nil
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

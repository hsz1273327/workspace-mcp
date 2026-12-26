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
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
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
	//Why: Bound RSA modulus and exponent sizes from untrusted JWKS payloads to
	// reject weak keys (<2048 bits), oversized DoS keys (>8192 bits), even moduli,
	// and exponents outside crypto/rsa's 3 <= E <= math.MaxInt32 odd contract.
	if len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, errors.New("invalid RSA exponent length")
	}
	if len(nBytes) > 1025 {
		return nil, fmt.Errorf("invalid RSA modulus byte length: %d", len(nBytes))
	}
	var e uint64
	for _, b := range eBytes {
		e = (e << 8) | uint64(b)
	}
	if e < 3 || e > math.MaxInt32 || e%2 == 0 {
		return nil, errors.New("invalid RSA exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	bitLen := n.BitLen()
	if bitLen < 2048 || bitLen > 8192 {
		return nil, fmt.Errorf("invalid RSA modulus size: %d bits", bitLen)
	}
	if n.Bit(0) == 0 {
		return nil, errors.New("invalid RSA modulus: even")
	}
	return &rsa.PublicKey{
		N: n,
		E: int(e),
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

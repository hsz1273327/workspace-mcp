package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func buildRawCompactJWT(t *testing.T, header, claims map[string]any, sig []byte) string {
	t.Helper()
	hdrJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	clmJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hdrJSON) + "." +
		base64.RawURLEncoding.EncodeToString(clmJSON) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyJWTWithCacheGoJoseBoundaries(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	const (
		issuer   = "https://idp.example.com"
		audience = "https://mcp.example.com"
	)
	keys := map[string]any{
		"rsa-1": &rsaKey.PublicKey,
		"ec-1":  &ecKey.PublicKey,
	}
	getKey := func(_ context.Context, kid string) (any, error) {
		k, ok := keys[kid]
		if !ok {
			return nil, errIdentityForbidden
		}
		return k, nil
	}

	baseClaims := map[string]any{
		"iss": issuer,
		"sub": "user-1",
		"aud": audience,
		"exp": now.Add(5 * time.Minute).Unix(),
		"nbf": now.Add(-1 * time.Minute).Unix(),
	}

	// 1. Reject alg:none
	noneTok := buildRawCompactJWT(t, map[string]any{"alg": "none", "kid": "rsa-1"}, baseClaims, nil)
	if _, err := verifyJWTWithCache(context.Background(), noneTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected alg:none token to be rejected")
	}

	// 2. Reject HS256 algorithm confusion against asymmetric verifier
	hs256Signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("01234567890123456789012345678901")}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "rsa-1"))
	if err != nil {
		t.Fatalf("new hs256 signer: %v", err)
	}
	hs256Tok, err := jwt.Signed(hs256Signer).Claims(baseClaims).Serialize()
	if err != nil {
		t.Fatalf("sign hs256: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), hs256Tok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected HS256 token to be rejected by asymmetric verifier")
	}

	// 3. Reject cross-algorithm key mismatch (RS256 header with EC kid, ES256 header with RSA kid)
	rsaSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "ec-1"))
	if err != nil {
		t.Fatalf("new rsa signer: %v", err)
	}
	rsaWrongKidTok, err := jwt.Signed(rsaSigner).Claims(baseClaims).Serialize()
	if err != nil {
		t.Fatalf("sign rsa: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), rsaWrongKidTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected RS256 token pointing to EC kid to be rejected")
	}

	ecSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: ecKey}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "rsa-1"))
	if err != nil {
		t.Fatalf("new ec signer: %v", err)
	}
	ecWrongKidTok, err := jwt.Signed(ecSigner).Claims(baseClaims).Serialize()
	if err != nil {
		t.Fatalf("sign ec: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), ecWrongKidTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected ES256 token pointing to RSA kid to be rejected")
	}

	// 4. Reject unknown kid
	rsaUnknownKidSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "missing-kid"))
	if err != nil {
		t.Fatalf("new rsa signer: %v", err)
	}
	unknownKidTok, err := jwt.Signed(rsaUnknownKidSigner).Claims(baseClaims).Serialize()
	if err != nil {
		t.Fatalf("sign rsa: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), unknownKidTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected unknown kid to be rejected")
	}

	// 5. Reject missing kid
	rsaNoKidSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}, nil)
	if err != nil {
		t.Fatalf("new rsa signer: %v", err)
	}
	noKidTok, err := jwt.Signed(rsaNoKidSigner).Claims(baseClaims).Serialize()
	if err != nil {
		t.Fatalf("sign rsa: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), noKidTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected missing kid to be rejected")
	}

	// 6. Reject unsupported crit header
	critSigner, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey},
		(&jose.SignerOptions{}).
			WithHeader(jose.HeaderKey("kid"), "rsa-1").
			WithHeader(jose.HeaderKey("crit"), []string{"x-custom"}).
			WithHeader(jose.HeaderKey("x-custom"), "1"),
	)
	if err != nil {
		t.Fatalf("new crit signer: %v", err)
	}
	critTok, err := jwt.Signed(critSigner).Claims(baseClaims).Serialize()
	if err != nil {
		t.Fatalf("sign crit: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), critTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected token with crit header to be rejected")
	}

	// 7. Reject expired and not-yet-valid tokens
	validRSASigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "rsa-1"))
	if err != nil {
		t.Fatalf("new valid rsa signer: %v", err)
	}
	expiredClaims := map[string]any{
		"iss": issuer,
		"sub": "user-1",
		"aud": audience,
		"exp": now.Add(-2 * time.Minute).Unix(),
	}
	expiredTok, err := jwt.Signed(validRSASigner).Claims(expiredClaims).Serialize()
	if err != nil {
		t.Fatalf("sign expired: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), expiredTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected expired token to be rejected")
	}

	futureClaims := map[string]any{
		"iss": issuer,
		"sub": "user-1",
		"aud": audience,
		"exp": now.Add(10 * time.Minute).Unix(),
		"nbf": now.Add(2 * time.Minute).Unix(),
	}
	futureTok, err := jwt.Signed(validRSASigner).Claims(futureClaims).Serialize()
	if err != nil {
		t.Fatalf("sign future: %v", err)
	}
	if _, err := verifyJWTWithCache(context.Background(), futureTok, issuer, audience, time.Minute, func() time.Time { return now }, getKey); err == nil {
		t.Fatal("expected not-yet-valid token to be rejected")
	}
}

func TestFetchJWKSKeysRejectsMalformedAndUnsupportedEntries(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p384 key: %v", err)
	}

	validPubJWK := jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "valid-rsa", Algorithm: string(jose.RS256), Use: "sig"}
	privJWK := jose.JSONWebKey{Key: rsaKey, KeyID: "priv-rsa", Algorithm: string(jose.RS256), Use: "sig"}
	encJWK := jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "enc-rsa", Algorithm: string(jose.RS256), Use: "enc"}
	wrongAlgJWK := jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "rs384-rsa", Algorithm: string(jose.RS384), Use: "sig"}
	p384JWK := jose.JSONWebKey{Key: &p384Key.PublicKey, KeyID: "p384-ec", Algorithm: string(jose.ES384), Use: "sig"}
	symJWK := jose.JSONWebKey{Key: []byte("01234567890123456789012345678901"), KeyID: "oct-1", Algorithm: string(jose.HS256), Use: "sig"}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []any{
				validPubJWK,
				privJWK,
				encJWK,
				wrongAlgJWK,
				p384JWK,
				symJWK,
				map[string]string{"kty": "EC", "crv": "P-256", "kid": "bad-ec", "x": "AAAA", "y": "AAAA"},
				map[string]string{"kty": "RSA", "kid": "", "n": "not-valid", "e": "AQAB"},
			},
		})
	}))
	defer srv.Close()

	keys, err := fetchJWKSKeys(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("fetchJWKSKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected exactly 1 valid key, got %d (%v)", len(keys), keys)
	}
	if _, ok := keys["valid-rsa"].(*rsa.PublicKey); !ok {
		t.Fatalf("expected valid-rsa *rsa.PublicKey, got %T", keys["valid-rsa"])
	}
}

func TestParseJWKPublicKeyEnforcesKeyOps(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	baseRaw, err := json.Marshal(jose.JSONWebKey{
		Key:       &rsaKey.PublicKey,
		KeyID:     "ops-key",
		Algorithm: string(jose.RS256),
	})
	if err != nil {
		t.Fatalf("marshal base jwk: %v", err)
	}
	withKeyOps := func(ops any) json.RawMessage {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(baseRaw, &m); err != nil {
			t.Fatalf("unmarshal base jwk: %v", err)
		}
		m["key_ops"] = ops
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal jwk with key_ops: %v", err)
		}
		return b
	}

	if kid, _, err := parseJWKPublicKey(withKeyOps([]string{"verify"})); err != nil || kid != "ops-key" {
		t.Fatalf("expected key_ops=[verify] to pass, got (%q, %v)", kid, err)
	}
	for _, tc := range []struct {
		name string
		ops  any
	}{
		{name: "encrypt_only", ops: []string{"encrypt"}},
		{name: "decrypt_only", ops: []string{"decrypt"}},
		{name: "sign_only", ops: []string{"sign"}},
		{name: "verify_and_encrypt", ops: []string{"verify", "encrypt"}},
		{name: "empty_array", ops: []string{}},
		{name: "malformed_type", ops: "verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseJWKPublicKey(withKeyOps(tc.ops)); err == nil {
				t.Fatalf("expected key_ops %v to be rejected", tc.ops)
			}
		})
	}
}

func TestBuiltinOAuthGoJoseBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "client-1",
		AdminPassword:       "correct-horse-battery-staple",
		SigningSecret:       secret,
		AllowedRedirectURIs: []string{"https://app.example.com/cb"},
		AccessTokenTTL:      10 * time.Minute,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	// Valid round-trip and header check
	tok, err := srv.signAccessToken("client-1", "mcp", now)
	if err != nil {
		t.Fatalf("signAccessToken: %v", err)
	}
	parsed, err := jwt.ParseSigned(tok, []jose.SignatureAlgorithm{jose.HS256})
	if err != nil {
		t.Fatalf("ParseSigned on minted token: %v", err)
	}
	if gotTyp := parsed.Headers[0].ExtraHeaders["typ"]; gotTyp != "JWT" {
		t.Fatalf("expected typ=JWT, got %v", gotTyp)
	}
	cid, err := srv.VerifyTokenWithClientID(context.Background(), tok)
	if err != nil || cid != "client-1" {
		t.Fatalf("VerifyTokenWithClientID = (%q, %v), want (client-1, nil)", cid, err)
	}

	validClaims := map[string]any{
		"iss":       "https://mcp.example.com",
		"sub":       builtinOAuthSubject,
		"aud":       "https://mcp.example.com/mcp",
		"client_id": "client-1",
		"iat":       now.Unix(),
		"nbf":       now.Unix(),
		"exp":       now.Add(10 * time.Minute).Unix(),
		"jti":       "jti-1",
	}

	// Reject alg:none
	noneTok := buildRawCompactJWT(t, map[string]any{"alg": "none", "typ": "JWT"}, validClaims, nil)
	if err := srv.VerifyToken(context.Background(), noneTok); err == nil {
		t.Fatal("expected alg:none to be rejected by BuiltinOAuthServer")
	}

	// Reject RS256 algorithm confusion
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	rsaSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("new rsa signer: %v", err)
	}
	rsaTok, err := jwt.Signed(rsaSigner).Claims(validClaims).Serialize()
	if err != nil {
		t.Fatalf("sign rsa: %v", err)
	}
	if err := srv.VerifyToken(context.Background(), rsaTok); err == nil {
		t.Fatal("expected RS256 token to be rejected by BuiltinOAuthServer")
	}

	// Reject crit header even with valid HS256 signature
	critHeader := map[string]any{"alg": "HS256", "typ": "JWT", "crit": []string{"x-ext"}, "x-ext": "1"}
	hdrB, _ := json.Marshal(critHeader)
	clmB, _ := json.Marshal(validClaims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(clmB)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	critTok := signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if err := srv.VerifyToken(context.Background(), critTok); err == nil {
		t.Fatal("expected crit header to be rejected by BuiltinOAuthServer")
	}

	// Reject tampered signature
	parts := strings.Split(tok, ".")
	parts[2] = "AAAA" + parts[2][4:]
	if err := srv.VerifyToken(context.Background(), strings.Join(parts, ".")); err == nil {
		t.Fatal("expected tampered signature to be rejected")
	}

	// Reject expired and not-yet-valid
	if err := srv.VerifyToken(context.Background(), func() string {
		tokPast, _ := srv.signAccessToken("client-1", "mcp", now.Add(-20*time.Minute))
		return tokPast
	}()); err == nil {
		t.Fatal("expected expired builtin token to be rejected")
	}
	if err := srv.VerifyToken(context.Background(), func() string {
		tokFuture, _ := srv.signAccessToken("client-1", "mcp", now.Add(5*time.Minute))
		return tokFuture
	}()); err == nil {
		t.Fatal("expected not-yet-valid builtin token to be rejected")
	}
}

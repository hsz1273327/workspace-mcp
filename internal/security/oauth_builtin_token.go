package security

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TokenHandler handles POST /oauth/token for grant_type=authorization_code and grant_type=refresh_token.
func (s *BuiltinOAuthServer) TokenHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")

		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeOAuthTokenError(w, http.StatusMethodNotAllowed, "invalid_request", "POST method required")
			return
		}

		clientIP := s.clientIP(r)
		if s.reserveTokenAttempt(clientIP) {
			w.Header().Set("Retry-After", strconv.Itoa(int(builtinRateLimitWindow.Seconds())))
			writeOAuthTokenError(w, http.StatusTooManyRequests, "slow_down", "too many failed token requests; try again later")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, builtinMaxFormBytes)
		if err := r.ParseForm(); err != nil {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}

		clientID, err := s.authenticateTokenClient(r)
		if err != nil {
			if s.hasConfidentialClient() {
				w.Header().Set("WWW-Authenticate", `Basic realm="workspace-mcp"`)
			}
			writeOAuthTokenError(w, http.StatusUnauthorized, "invalid_client", err.Error())
			return
		}

		grantType := strings.TrimSpace(r.PostFormValue("grant_type"))
		switch grantType {
		case "authorization_code":
			if s.handleAuthorizationCodeGrant(w, r, clientID) {
				s.clearFailedTokenReqs(clientIP)
			}
		case "refresh_token":
			if s.handleRefreshTokenGrant(w, r, clientID) {
				s.clearFailedTokenReqs(clientIP)
			}
		default:
			writeOAuthTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grant types are authorization_code and refresh_token")
		}
	})
}

func (s *BuiltinOAuthServer) hasConfidentialClient() bool {
	for _, c := range s.clients {
		if c.clientSecret != "" {
			return true
		}
	}
	return false
}

func (s *BuiltinOAuthServer) findClient(clientID string) *registeredOAuthClient {
	var matched *registeredOAuthClient
	for _, c := range s.clients {
		if constantTimeSecretEqual(clientID, c.clientID) {
			matched = c
		}
	}
	return matched
}

func (s *BuiltinOAuthServer) findClientBasic(rawBasicUser string) *registeredOAuthClient {
	trimmed := strings.TrimSpace(rawBasicUser)
	var matched *registeredOAuthClient
	for _, c := range s.clients {
		if matchBasicCredential(trimmed, c.clientID) {
			matched = c
		}
	}
	return matched
}

func (s *BuiltinOAuthServer) authenticateTokenClient(r *http.Request) (string, error) {
	basicUser, basicPass, hasBasic := r.BasicAuth()
	formID := strings.TrimSpace(r.PostFormValue("client_id"))
	formSecret := r.PostFormValue("client_secret")

	if hasBasic && formSecret != "" {
		return "", errors.New("multiple client authentication methods provided")
	}

	if hasBasic {
		// RFC 6749 §2.3.1 mandates application/x-www-form-urlencoded encoding of client_id
		// and client_secret inside HTTP Basic Auth; also accept raw values for compatibility
		// with clients that omit form-encoding before Base64.
		client := s.findClientBasic(basicUser)
		if client == nil {
			return "", errors.New("invalid client credentials")
		}
		if formID != "" && !constantTimeSecretEqual(formID, client.clientID) {
			return "", errors.New("invalid client credentials")
		}
		if client.clientSecret != "" && !matchBasicCredential(basicPass, client.clientSecret) {
			return "", errors.New("invalid client credentials")
		}
		return client.clientID, nil
	}

	client := s.findClient(formID)
	if client == nil {
		return "", errors.New("invalid client credentials")
	}
	if client.clientSecret != "" {
		if !constantTimeSecretEqual(formSecret, client.clientSecret) {
			return "", errors.New("invalid client credentials")
		}
	}
	return client.clientID, nil
}

func matchBasicCredential(raw, expected string) bool {
	if decoded, err := url.QueryUnescape(raw); err == nil {
		if constantTimeSecretEqual(decoded, expected) {
			return true
		}
	}
	return constantTimeSecretEqual(raw, expected)
}

// constantTimeSecretEqual compares arbitrary-length secret strings via fixed-size
// SHA-256 digests so unequal input lengths do not leak through ConstantTimeCompare timing.
func constantTimeSecretEqual(a, b string) bool {
	ah := sha256.Sum256([]byte(a))
	bh := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ah[:], bh[:]) == 1
}

func (s *BuiltinOAuthServer) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request, clientID string) bool {
	code := strings.TrimSpace(r.PostFormValue("code"))
	redirectURI := strings.TrimSpace(r.PostFormValue("redirect_uri"))
	codeVerifier := strings.TrimSpace(r.PostFormValue("code_verifier"))

	if code == "" || redirectURI == "" || codeVerifier == "" {
		writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, and code_verifier are required")
		return false
	}
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "invalid PKCE code_verifier length")
		return false
	}

	now := s.nowFunc()
	s.mu.Lock()
	rec, ok := s.codes[code]
	if ok {
		// Single-use consumption: always delete immediately upon lookup.
		delete(s.codes, code)
	}
	s.pruneExpiredCodesLocked(now)
	s.mu.Unlock()

	if !ok || now.After(rec.ExpiresAt) {
		writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or expired")
		return false
	}
	if rec.ClientID != clientID || rec.RedirectURI != redirectURI {
		writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code binding mismatch")
		return false
	}
	if !verifyPKCES256(codeVerifier, rec.CodeChallenge) {
		writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return false
	}

	return s.issueTokenPair(w, clientID, rec.Scope)
}

func (s *BuiltinOAuthServer) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, clientID string) bool {
	rawRefresh := strings.TrimSpace(r.PostFormValue("refresh_token"))
	if rawRefresh == "" {
		writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return false
	}

	tokenHash := hashTokenHex(rawRefresh)
	now := s.nowFunc()

	s.mu.Lock()
	rec, ok := s.refreshTokens[tokenHash]
	if !ok || now.After(rec.ExpiresAt) || rec.ClientID != clientID {
		if ok && now.After(rec.ExpiresAt) {
			delete(s.refreshTokens, tokenHash)
		}
		s.pruneExpiredRefreshLocked(now)
		s.mu.Unlock()
		writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid or expired")
		return false
	}
	scope := rec.Scope
	s.mu.Unlock()

	//Why: Perform refresh token rotation (validate old -> delete old -> prune/evict -> insert new ->
	// single state_file persist) as one atomic transaction under s.mu with full map snapshot rollback
	// so a transient write failure neither drops the old token on disk nor loses evicted entries.
	return s.issueTokenPairWithRotation(w, clientID, scope, tokenHash)
}

func (s *BuiltinOAuthServer) issueTokenPair(w http.ResponseWriter, clientID, scope string) bool {
	return s.issueTokenPairWithRotation(w, clientID, scope, "")
}

func (s *BuiltinOAuthServer) issueTokenPairWithRotation(w http.ResponseWriter, clientID, scope, rotateFromHash string) bool {
	now := s.nowFunc()
	accessToken, err := s.signAccessToken(clientID, scope, now)
	if err != nil {
		writeOAuthTokenError(w, http.StatusInternalServerError, "server_error", "failed to mint access token")
		return false
	}
	refreshToken, err := randomBase64URL(builtinTokenBytes)
	if err != nil {
		writeOAuthTokenError(w, http.StatusInternalServerError, "server_error", "failed to mint refresh token")
		return false
	}

	refreshHash := hashTokenHex(refreshToken)
	s.mu.Lock()
	if rotateFromHash != "" {
		rec, ok := s.refreshTokens[rotateFromHash]
		if !ok || now.After(rec.ExpiresAt) || rec.ClientID != clientID {
			if ok && now.After(rec.ExpiresAt) {
				delete(s.refreshTokens, rotateFromHash)
			}
			s.pruneExpiredRefreshLocked(now)
			s.mu.Unlock()
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid or expired")
			return false
		}
	}
	var snapshot map[string]refreshTokenRecord
	if s.stateFile != "" {
		snapshot = cloneRefreshTokens(s.refreshTokens)
	}
	if rotateFromHash != "" {
		delete(s.refreshTokens, rotateFromHash)
	}
	s.pruneExpiredRefreshLocked(now)
	if len(s.refreshTokens) >= builtinMaxRefresh {
		s.evictOldestRefreshLocked()
	}
	s.refreshTokens[refreshHash] = refreshTokenRecord{
		ClientID:  clientID,
		Scope:     scope,
		ExpiresAt: now.Add(s.refreshTokenTTL),
	}
	if s.stateFile != "" {
		if err := s.saveStateFileLocked(); err != nil {
			s.refreshTokens = snapshot
			s.mu.Unlock()
			slog.Error("failed to persist built-in oauth state_file", "path", s.stateFile, "error", err)
			writeOAuthTokenError(w, http.StatusInternalServerError, "server_error", "failed to persist issued refresh token")
			return false
		}
	}
	s.mu.Unlock()

	slog.Info("built-in oauth token pair issued", "client_id", clientID, "scope", scope)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(builtinTokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessTokenTTL.Seconds()),
		RefreshToken: refreshToken,
		Scope:        scope,
	})
	return true
}

func cloneRefreshTokens(src map[string]refreshTokenRecord) map[string]refreshTokenRecord {
	dst := make(map[string]refreshTokenRecord, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (s *BuiltinOAuthServer) signAccessToken(clientID, scope string, now time.Time) (string, error) {
	jti, err := randomBase64URL(16)
	if err != nil {
		return "", err
	}
	hdrJSON, err := json.Marshal(builtinJWTHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	claims := builtinJWTClaims{
		Iss:      s.publicURL,
		Sub:      builtinOAuthSubject,
		Aud:      s.resourceURL,
		ClientID: clientID,
		Scope:    scope,
		Iat:      now.Unix(),
		Nbf:      now.Unix(),
		Exp:      now.Add(s.accessTokenTTL).Unix(),
		Jti:      jti,
	}
	clmJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	mac := hmac.New(sha256.New, s.signingSecret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// VerifyToken validates an HS256 JWT access token minted by this BuiltinOAuthServer.
func (s *BuiltinOAuthServer) VerifyToken(_ context.Context, rawToken string) error {
	_, err := s.verifyAndParseToken(rawToken)
	return err
}

// VerifyTokenWithClientID validates an HS256 JWT access token minted by this BuiltinOAuthServer
// and returns the authenticated client_id from its claims.
func (s *BuiltinOAuthServer) VerifyTokenWithClientID(_ context.Context, rawToken string) (string, error) {
	claims, err := s.verifyAndParseToken(rawToken)
	if err != nil {
		return "", err
	}
	return claims.ClientID, nil
}

func (s *BuiltinOAuthServer) verifyAndParseToken(rawToken string) (*builtinJWTClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode header: %w", err)
	}
	var hdr builtinJWTHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("unmarshal header: %w", err)
	}
	if hdr.Alg != "HS256" {
		return nil, fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, s.signingSecret)
	mac.Write([]byte(signingInput))
	if !hmac.Equal(sigBytes, mac.Sum(nil)) {
		return nil, errors.New("invalid jwt signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	var claims builtinJWTClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}
	if strings.TrimRight(claims.Iss, "/") != s.publicURL {
		return nil, fmt.Errorf("jwt issuer mismatch: got %q", claims.Iss)
	}
	if claims.Aud != s.resourceURL && claims.Aud != s.publicURL {
		return nil, errors.New("jwt audience mismatch")
	}
	if claims.Sub != builtinOAuthSubject || s.findClient(claims.ClientID) == nil {
		return nil, errIdentityForbidden
	}

	now := s.nowFunc()
	if claims.Exp == 0 || now.After(time.Unix(claims.Exp, 0).Add(builtinClockSkew)) {
		return nil, errors.New("jwt expired")
	}
	if claims.Nbf != 0 && now.Add(builtinClockSkew).Before(time.Unix(claims.Nbf, 0)) {
		return nil, errors.New("jwt not yet valid")
	}
	return &claims, nil
}

func (s *BuiltinOAuthServer) pruneExpiredCodesLocked(now time.Time) {
	for code, rec := range s.codes {
		if now.After(rec.ExpiresAt) {
			delete(s.codes, code)
		}
	}
}

func (s *BuiltinOAuthServer) pruneExpiredRefreshLocked(now time.Time) {
	for h, rec := range s.refreshTokens {
		if now.After(rec.ExpiresAt) {
			delete(s.refreshTokens, h)
		}
	}
}

func (s *BuiltinOAuthServer) evictOldestRefreshLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, rec := range s.refreshTokens {
		if first || rec.ExpiresAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = rec.ExpiresAt
			first = false
		}
	}
	if !first {
		delete(s.refreshTokens, oldestKey)
	}
}

func verifyPKCES256(verifier, expectedChallenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return constantTimeSecretEqual(computed, expectedChallenge)
}

func randomBase64URL(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashTokenHex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func writeOAuthTokenError(w http.ResponseWriter, status int, errCode, errDesc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": errDesc,
	})
}

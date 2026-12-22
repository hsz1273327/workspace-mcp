package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const (
	dashboardSessionCookieName = "workspace_mcp_tasks_session"
	dashboardCSRFCookieName    = "workspace_mcp_tasks_csrf"
	dashboardTokenDomain       = "workspace-mcp:tasks-dashboard:v1:"
)

type dashboardSessionClaims struct {
	ClientID string `json:"cid"`
	Exp      int64  `json:"exp"`
	JTI      string `json:"jti"`
}

// VerifyDashboardLogin authenticates a tasks dashboard login using a registered client_id
// and the built-in admin password, sharing the per-IP sliding-window brute-force rate limiter.
func (s *BuiltinOAuthServer) VerifyDashboardLogin(r *http.Request, clientID, password string) (rateLimited bool, ok bool) {
	ip := s.clientIP(r)
	ipLimited, globalLimited := s.reserveLoginAttempt(ip)
	if ipLimited {
		return true, false
	}

	cid := strings.TrimSpace(clientID)
	client := s.findClient(cid)
	busyLimited, passOK := s.verifyAdminPasswordWithGlobalLimit(password, globalLimited)
	if busyLimited {
		return true, false
	}
	if client == nil || !passOK {
		if globalLimited {
			return true, false
		}
		return false, false
	}

	s.clearFailedLogins(ip)
	return false, true
}

// IssueDashboardCSRFCookie sets a short-lived (10m) HttpOnly CSRF cookie scoped to cookiePath.
func (s *BuiltinOAuthServer) IssueDashboardCSRFCookie(w http.ResponseWriter, cookiePath string) (string, error) {
	return s.IssueDashboardCSRFCookieWithTTL(w, cookiePath, 10*time.Minute)
}

// IssueDashboardCSRFCookieWithTTL sets an HttpOnly CSRF cookie scoped to cookiePath with the given TTL.
func (s *BuiltinOAuthServer) IssueDashboardCSRFCookieWithTTL(w http.ResponseWriter, cookiePath string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf[:])
	http.SetCookie(w, &http.Cookie{
		Name:     dashboardCSRFCookieName,
		Value:    tok,
		Path:     cookiePath,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(strings.ToLower(s.publicURL), "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	return tok, nil
}

// EnsureDashboardCSRFCookieWithTTL reuses a valid existing dashboard CSRF cookie token on r
// (refreshing its TTL on w) or mints a fresh token when absent/malformed.
//
// Why: Rotating the CSRF cookie on every GET /tasks invalidates logout forms in other open
// dashboard tabs; reusing a valid 48-hex-char token preserves multi-tab logout while still
// refreshing the cookie TTL to match the dashboard session lifetime.
func (s *BuiltinOAuthServer) EnsureDashboardCSRFCookieWithTTL(w http.ResponseWriter, r *http.Request, cookiePath string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if r != nil {
		if c, err := r.Cookie(dashboardCSRFCookieName); err == nil && isValidDashboardCSRFToken(c.Value) {
			http.SetCookie(w, &http.Cookie{
				Name:     dashboardCSRFCookieName,
				Value:    c.Value,
				Path:     cookiePath,
				MaxAge:   int(ttl.Seconds()),
				HttpOnly: true,
				Secure:   strings.HasPrefix(strings.ToLower(s.publicURL), "https://"),
				SameSite: http.SameSiteLaxMode,
			})
			return c.Value, nil
		}
	}
	return s.IssueDashboardCSRFCookieWithTTL(w, cookiePath, ttl)
}

func isValidDashboardCSRFToken(tok string) bool {
	if len(tok) != 48 {
		return false
	}
	_, err := hex.DecodeString(tok)
	return err == nil
}

// VerifyDashboardCSRF validates the double-submit CSRF token from cookie and form submission.
func (s *BuiltinOAuthServer) VerifyDashboardCSRF(r *http.Request, formToken string) bool {
	c, err := r.Cookie(dashboardCSRFCookieName)
	if err != nil || strings.TrimSpace(formToken) == "" {
		return false
	}
	return constantTimeSecretEqual(c.Value, strings.TrimSpace(formToken))
}

// IssueDashboardSessionCookie mints a signed HttpOnly SameSite=Lax cookie bound to clientID.
func (s *BuiltinOAuthServer) IssueDashboardSessionCookie(w http.ResponseWriter, cookiePath, clientID string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	claims := dashboardSessionClaims{
		ClientID: strings.TrimSpace(clientID),
		Exp:      s.nowFunc().Add(ttl).Unix(),
		JTI:      hex.EncodeToString(nonce[:]),
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	sig := s.signDashboardPayload(payloadB64)
	http.SetCookie(w, &http.Cookie{
		Name:     dashboardSessionCookieName,
		Value:    payloadB64 + "." + sig,
		Path:     cookiePath,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(strings.ToLower(s.publicURL), "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// VerifyDashboardSessionCookie validates the signed dashboard session cookie and verifies
// the bound client_id is still registered and unexpired, and that the session has not been
// revoked server-side (logout).
func (s *BuiltinOAuthServer) VerifyDashboardSessionCookie(r *http.Request) (string, bool) {
	claims, ok := s.parseDashboardSessionCookie(r)
	if !ok {
		return "", false
	}
	now := s.nowFunc().Unix()
	if s.isDashboardSessionRevoked(claims.JTI, now) {
		return "", false
	}
	return claims.ClientID, true
}

// RevokeDashboardSessionCookie revokes the valid dashboard session cookie presented on r
// so it cannot be replayed after logout, even though the cookie itself is only cleared
// client-side. Invalid, expired, or already-revoked cookies are ignored.
func (s *BuiltinOAuthServer) RevokeDashboardSessionCookie(r *http.Request) {
	claims, ok := s.parseDashboardSessionCookie(r)
	if !ok {
		return
	}
	now := s.nowFunc().Unix()
	if claims.Exp <= now {
		return
	}
	//Why: Acquire s.mu before s.dashboardMu (matching saveStateFileLocked's lock order)
	// so we can persist dashboard logout revocations to state_file without risking deadlock.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dashboardMu.Lock()
	if s.revokedDashboardJTIs == nil {
		s.revokedDashboardJTIs = make(map[string]int64)
	}
	s.pruneRevokedDashboardJTIsLocked(now)
	s.revokedDashboardJTIs[claims.JTI] = claims.Exp
	s.dashboardMu.Unlock()
	if err := s.saveStateFileLocked(); err != nil {
		slog.Warn("failed to persist revoked dashboard session", "error", err)
	}
}

// parseDashboardSessionCookie verifies the cookie signature and claims without consulting
// the revocation list, so both Verify and Revoke can share the same validation path.
func (s *BuiltinOAuthServer) parseDashboardSessionCookie(r *http.Request) (dashboardSessionClaims, bool) {
	c, err := r.Cookie(dashboardSessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return dashboardSessionClaims{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return dashboardSessionClaims{}, false
	}
	expectedSig := s.signDashboardPayload(parts[0])
	if !constantTimeSecretEqual(parts[1], expectedSig) {
		return dashboardSessionClaims{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return dashboardSessionClaims{}, false
	}
	var claims dashboardSessionClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return dashboardSessionClaims{}, false
	}
	if strings.TrimSpace(claims.JTI) == "" {
		return dashboardSessionClaims{}, false
	}
	//Why: Match standard JWT exp exclusivity (expired at now >= exp) and stay aligned
	// with pruneRevokedDashboardJTIsLocked (exp <= now) so revoked sessions cannot slip through at exp == now.
	if s.nowFunc().Unix() >= claims.Exp {
		return dashboardSessionClaims{}, false
	}
	if s.findClient(claims.ClientID) == nil {
		return dashboardSessionClaims{}, false
	}
	return claims, true
}

func (s *BuiltinOAuthServer) isDashboardSessionRevoked(jti string, now int64) bool {
	s.dashboardMu.Lock()
	defer s.dashboardMu.Unlock()
	s.pruneRevokedDashboardJTIsLocked(now)
	_, revoked := s.revokedDashboardJTIs[jti]
	return revoked
}

func (s *BuiltinOAuthServer) pruneRevokedDashboardJTIsLocked(now int64) {
	for jti, exp := range s.revokedDashboardJTIs {
		if exp <= now {
			delete(s.revokedDashboardJTIs, jti)
		}
	}
}

// ClearDashboardSessionCookie expires the dashboard session cookie.
func (s *BuiltinOAuthServer) ClearDashboardSessionCookie(w http.ResponseWriter, cookiePath string) {
	http.SetCookie(w, &http.Cookie{
		Name:     dashboardSessionCookieName,
		Value:    "",
		Path:     cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   strings.HasPrefix(strings.ToLower(s.publicURL), "https://"),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *BuiltinOAuthServer) signDashboardPayload(payloadB64 string) string {
	mac := hmac.New(sha256.New, s.signingSecret)
	_, _ = mac.Write([]byte(dashboardTokenDomain))
	_, _ = mac.Write([]byte(payloadB64))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

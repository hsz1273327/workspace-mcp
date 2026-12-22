package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

type authorizeTemplateData struct {
	ClientID            string
	RedirectURI         string
	RedirectHost        string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	CSRFToken           string
	Error               string
}

var authorizePageTmpl = template.Must(template.New("authorize").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="icon" type="image/png" sizes="128x128" href="/icon.png">
<link rel="shortcut icon" href="/favicon.ico">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<title>workspace-mcp Authorization</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; display: flex; justify-content: center; align-items: center; min-height: 100vh; box-sizing: border-box; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; max-width: 420px; width: 100%; padding: 28px; box-shadow: 0 20px 40px rgba(0,0,0,0.35); }
  h1 { margin: 0 0 8px; font-size: 20px; color: #f8fafc; }
  p.sub { margin: 0 0 20px; font-size: 14px; color: #94a3b8; line-height: 1.5; }
  .meta { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; margin-bottom: 18px; font-size: 13px; }
  .meta div { margin: 4px 0; word-break: break-all; }
  .meta strong { color: #cbd5e1; }
  .err { background: #450a0a; border: 1px solid #991b1b; color: #fecaca; border-radius: 8px; padding: 10px 12px; margin-bottom: 16px; font-size: 13px; }
  label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; }
  input[type=password] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 15px; margin-bottom: 18px; }
  .actions { display: flex; gap: 10px; }
  button { flex: 1; padding: 10px 14px; border-radius: 8px; border: none; font-size: 14px; font-weight: 600; cursor: pointer; }
  button.approve { background: #2563eb; color: #ffffff; }
  button.deny { background: #334155; color: #e2e8f0; }
</style>
</head>
<body>
  <div class="card">
    <h1>Authorize workspace-mcp</h1>
    <p class="sub">Sign in with your administrator password to grant this MCP client access to your workspace control plane.</p>
    <div class="meta">
      <div><strong>Client:</strong> {{.ClientID}}</div>
      <div><strong>Callback:</strong> {{.RedirectHost}}</div>
      {{if .Scope}}<div><strong>Scope:</strong> {{.Scope}}</div>{{end}}
    </div>
    {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="{{.ClientID}}">
      <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
      <input type="hidden" name="response_type" value="code">
      <input type="hidden" name="scope" value="{{.Scope}}">
      <input type="hidden" name="state" value="{{.State}}">
      <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
      <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <label for="password">Administrator Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">Authorize</button>
      </div>
    </form>
  </div>
</body>
</html>
`))

// AuthorizeHandler serves GET (login/consent page) and POST (credential verification + code issuance) on /oauth/authorize.
func (s *BuiltinOAuthServer) AuthorizeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setOAuthSecurityHeaders(w)

		switch r.Method {
		case http.MethodGet:
			s.handleAuthorizeGet(w, r)
		case http.MethodPost:
			s.handleAuthorizePost(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func (s *BuiltinOAuthServer) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	scope := strings.TrimSpace(q.Get("scope"))
	state := q.Get("state")
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))

	if err := s.validateAuthorizeBaseParams(clientID, redirectURI); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errCode, errDesc := validateAuthorizeFlowParams(responseType, codeChallenge, codeChallengeMethod); errCode != "" {
		redirectOAuthError(w, r, redirectURI, errCode, errDesc, state)
		return
	}

	csrfToken, err := s.issueCSRFCookie(w)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.renderAuthorizePage(w, http.StatusOK, authorizeTemplateData{
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		RedirectHost:        displayRedirectHost(redirectURI),
		Scope:               scope,
		State:               state,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		CSRFToken:           csrfToken,
	})
}

func (s *BuiltinOAuthServer) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, builtinMaxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}

	clientID := strings.TrimSpace(r.PostFormValue("client_id"))
	redirectURI := strings.TrimSpace(r.PostFormValue("redirect_uri"))
	responseType := strings.TrimSpace(r.PostFormValue("response_type"))
	scope := strings.TrimSpace(r.PostFormValue("scope"))
	state := r.PostFormValue("state")
	codeChallenge := strings.TrimSpace(r.PostFormValue("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(r.PostFormValue("code_challenge_method"))
	decision := strings.TrimSpace(r.PostFormValue("decision"))
	csrfForm := strings.TrimSpace(r.PostFormValue("csrf_token"))
	password := r.PostFormValue("password")

	if err := s.validateAuthorizeBaseParams(clientID, redirectURI); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errCode, errDesc := validateAuthorizeFlowParams(responseType, codeChallenge, codeChallengeMethod); errCode != "" {
		redirectOAuthError(w, r, redirectURI, errCode, errDesc, state)
		return
	}

	csrfCookie, err := r.Cookie(builtinCSRFCookieName)
	if err != nil || csrfForm == "" || !constantTimeSecretEqual(csrfCookie.Value, csrfForm) {
		newCSRF, _ := s.issueCSRFCookie(w)
		s.renderAuthorizePage(w, http.StatusForbidden, authorizeTemplateData{
			ClientID:            clientID,
			RedirectURI:         redirectURI,
			RedirectHost:        displayRedirectHost(redirectURI),
			Scope:               scope,
			State:               state,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			CSRFToken:           newCSRF,
			Error:               "Invalid or expired session token. Please try again.",
		})
		return
	}

	if strings.EqualFold(decision, "deny") {
		redirectOAuthError(w, r, redirectURI, "access_denied", "user denied authorization", state)
		return
	}
	if !strings.EqualFold(decision, "approve") {
		redirectOAuthError(w, r, redirectURI, "invalid_request", "invalid authorization decision", state)
		return
	}

	clientIP := s.clientIP(r)
	renderRateLimited := func() {
		w.Header().Set("Retry-After", strconv.Itoa(int(builtinRateLimitWindow.Seconds())))
		newCSRF, _ := s.issueCSRFCookie(w)
		s.renderAuthorizePage(w, http.StatusTooManyRequests, authorizeTemplateData{
			ClientID:            clientID,
			RedirectURI:         redirectURI,
			RedirectHost:        displayRedirectHost(redirectURI),
			Scope:               scope,
			State:               state,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			CSRFToken:           newCSRF,
			Error:               "Too many failed login attempts. Please wait and try again.",
		})
	}
	ipLimited, globalLimited := s.reserveLoginAttempt(clientIP)
	if ipLimited {
		renderRateLimited()
		return
	}

	busyLimited, passOK := s.verifyAdminPasswordWithGlobalLimit(password, globalLimited)
	if busyLimited {
		renderRateLimited()
		return
	}
	if !passOK {
		if globalLimited {
			renderRateLimited()
			return
		}
		newCSRF, _ := s.issueCSRFCookie(w)
		s.renderAuthorizePage(w, http.StatusUnauthorized, authorizeTemplateData{
			ClientID:            clientID,
			RedirectURI:         redirectURI,
			RedirectHost:        displayRedirectHost(redirectURI),
			Scope:               scope,
			State:               state,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			CSRFToken:           newCSRF,
			Error:               "Invalid administrator password.",
		})
		return
	}

	s.clearFailedLogins(clientIP)

	code, err := randomBase64URL(builtinTokenBytes)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	now := s.nowFunc()
	s.mu.Lock()
	s.pruneExpiredCodesLocked(now)
	if len(s.codes) >= builtinMaxCodes {
		s.mu.Unlock()
		http.Error(w, "too many pending authorization requests", http.StatusServiceUnavailable)
		return
	}
	s.codes[code] = authCodeRecord{
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		Scope:         scope,
		CodeChallenge: codeChallenge,
		ExpiresAt:     now.Add(builtinAuthCodeTTL),
	}
	s.mu.Unlock()
	qp := target.Query()
	qp.Set("code", code)
	if state != "" {
		qp.Set("state", state)
	}
	slog.Info("built-in oauth authorization approved", "client_id", clientID)
	target.RawQuery = qp.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (s *BuiltinOAuthServer) validateAuthorizeBaseParams(clientID, redirectURI string) error {
	client := s.findClient(clientID)
	if client == nil || !client.isRedirectURIAllowed(redirectURI) {
		// Unauthenticated callers must not be able to enumerate valid client_id
		// values by distinguishing an unknown client_id from a disallowed
		// redirect_uri.
		return errors.New("invalid client_id or redirect_uri")
	}
	return nil
}

func (c *registeredOAuthClient) isRedirectURIAllowed(redirectURI string) bool {
	if _, ok := c.allowedRedirects[redirectURI]; ok {
		return true
	}
	if len(c.allowedRedirectPrefixes) == 0 || redirectURI == "" {
		return false
	}
	for i := 0; i < len(redirectURI); i++ {
		b := redirectURI[i]
		if b <= 0x20 || b == 0x7f || b == '"' || b == '\\' || b == '*' {
			return false
		}
	}
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	//Why: Repeatedly unescape the raw path until convergence so double-encoded traversal
	// sequences (e.g. %252e%252e or %255c) cannot escape the allowed callback path prefix
	// on downstream servers that decode more than once.
	cur := u.EscapedPath()
	for step := 0; step < 8; step++ {
		if !isSafeRedirectPath(cur) {
			return false
		}
		next, unescErr := url.PathUnescape(cur)
		if unescErr != nil {
			return false
		}
		if next == cur {
			break
		}
		cur = next
		if step == 7 {
			return false
		}
	}
	if !isSafeRedirectPath(u.Path) || !isSafeRedirectPath(cur) {
		return false
	}
	cleaned := path.Clean(cur)
	for _, rule := range c.allowedRedirectPrefixes {
		if !strings.EqualFold(u.Scheme, rule.scheme) || !strings.EqualFold(u.Host, rule.host) {
			continue
		}
		if strings.HasPrefix(u.Path, rule.path) && strings.HasPrefix(cur, rule.path) && (strings.HasPrefix(cleaned, rule.path) || cleaned+"/" == rule.path) {
			return true
		}
	}
	return false
}

func isSafeRedirectPath(p string) bool {
	lower := strings.ToLower(p)
	if strings.Contains(p, "..") || strings.Contains(p, "\\") || strings.Contains(p, "//") || strings.Contains(lower, "%2e") || strings.Contains(lower, "%5c") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= 0x20 || p[i] == 0x7f {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func parseRedirectPrefixRule(raw string) (redirectPrefixRule, error) {
	if strings.Contains(raw, "*") {
		return redirectPrefixRule{}, errors.New("wildcards are forbidden")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return redirectPrefixRule{}, errors.New("contains invalid characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return redirectPrefixRule{}, errors.New("must be a clean absolute URI prefix without query, fragment, or userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return redirectPrefixRule{}, errors.New("must use https:// (or http:// on loopback only)")
	}
	if !strings.HasPrefix(u.Path, "/") || !strings.HasSuffix(u.Path, "/") || u.Path == "/" {
		return redirectPrefixRule{}, errors.New("must include a non-root path ending with '/'")
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") {
		return redirectPrefixRule{}, errors.New("path must not contain '..' or '//'")
	}
	return redirectPrefixRule{
		scheme: scheme,
		host:   strings.ToLower(u.Host),
		path:   u.Path,
	}, nil
}

func validateAuthorizeFlowParams(responseType, codeChallenge, codeChallengeMethod string) (errCode, errDesc string) {
	if responseType != "code" {
		return "unsupported_response_type", "only response_type=code is supported"
	}
	if codeChallengeMethod != "S256" {
		return "invalid_request", "PKCE code_challenge_method=S256 is required"
	}
	if len(codeChallenge) < 43 || len(codeChallenge) > 128 {
		return "invalid_request", "valid PKCE code_challenge is required"
	}
	return "", ""
}

func (s *BuiltinOAuthServer) issueCSRFCookie(w http.ResponseWriter) (string, error) {
	tok, err := randomBase64URL(builtinCSRFTokenBytes)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     builtinCSRFCookieName,
		Value:    tok,
		Path:     "/oauth/authorize",
		HttpOnly: true,
		Secure:   strings.HasPrefix(strings.ToLower(s.publicURL), "https://"),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	return tok, nil
}

func (s *BuiltinOAuthServer) renderAuthorizePage(w http.ResponseWriter, status int, data authorizeTemplateData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = authorizePageTmpl.Execute(w, data)
}

// verifyPassword validates candidate against configured adminPassword in constant time.
// Supported formats:
//   - "pbkdf2-sha256:<iterations>$<salt_rawurl_b64>$<dk_rawurl_b64>"
//   - "sha256:<64-char-hex>"
//   - raw plaintext string (from environment variable)
func verifyPassword(candidate, configured string) bool {
	if strings.HasPrefix(configured, "pbkdf2-sha256:") {
		spec := strings.TrimPrefix(configured, "pbkdf2-sha256:")
		parts := strings.Split(spec, "$")
		if len(parts) != 3 {
			return false
		}
		iter, err := strconv.Atoi(parts[0])
		// Upper bound caps CPU cost for attacker-supplied or misconfigured hashes (DoS).
		if err != nil || iter < 10000 || iter > 600000 {
			return false
		}
		salt, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil || len(salt) < 8 {
			return false
		}
		expectedDK, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(expectedDK) < 16 {
			return false
		}
		actualDK := pbkdf2SHA256([]byte(candidate), salt, iter, len(expectedDK))
		return subtle.ConstantTimeCompare(actualDK, expectedDK) == 1
	}

	if strings.HasPrefix(configured, "sha256:") {
		hexHash := strings.TrimSpace(strings.TrimPrefix(configured, "sha256:"))
		expectedBytes, err := hex.DecodeString(hexHash)
		if err != nil || len(expectedBytes) != sha256.Size {
			return false
		}
		sum := sha256.Sum256([]byte(candidate))
		return subtle.ConstantTimeCompare(sum[:], expectedBytes) == 1
	}

	return constantTimeSecretEqual(candidate, configured)
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using only Go stdlib.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockBuf [4]byte

	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf := hmac.New(sha256.New, password)
		prf.Write(salt)
		prf.Write(blockBuf[:])
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func displayRedirectHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

func redirectOAuthError(w http.ResponseWriter, r *http.Request, redirectURI, errCode, errDesc, state string) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, errDesc, http.StatusBadRequest)
		return
	}
	qp := target.Query()
	qp.Set("error", errCode)
	if errDesc != "" {
		qp.Set("error_description", errDesc)
	}
	if state != "" {
		qp.Set("state", state)
	}
	target.RawQuery = qp.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

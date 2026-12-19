package security

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MinSigningSecretBytes enforces at least 256 bits of entropy for explicit HMAC signing secrets.
	MinSigningSecretBytes = 32
	// MinRecommendedPasswordRunes is the recommended minimum length for admin/dashboard passwords.
	MinRecommendedPasswordRunes = 12

	builtinOAuthSubject          = "owner"
	builtinAuthCodeTTL           = 60 * time.Second
	builtinCSRFTokenBytes        = 32
	builtinTokenBytes            = 32
	builtinCSRFCookieName        = "workspace_mcp_oauth_csrf"
	builtinMaxFormBytes          = 16 * 1024
	builtinMaxCodes              = 128
	builtinMaxRefresh            = 64
	builtinMaxRateLimitIPs       = 1024
	builtinRateLimitMax          = 10
	builtinGlobalRateLimitMax    = 100
	builtinGlobalRateLimitWindow = time.Minute
	builtinTokenRateLimitMax     = 20
	builtinRateLimitWindow       = 15 * time.Minute
	builtinClockSkew             = time.Minute
)

type oauthClientIDContextKey struct{}

// WithOAuthClientID attaches an authenticated built-in OAuth client_id to ctx.
func WithOAuthClientID(ctx context.Context, clientID string) context.Context {
	return context.WithValue(ctx, oauthClientIDContextKey{}, clientID)
}

// OAuthClientIDFromContext returns the authenticated built-in OAuth client_id from ctx, if present.
func OAuthClientIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(oauthClientIDContextKey{}).(string); ok {
		return v
	}
	return ""
}

// BuiltinOAuthClient defines an individual registered OAuth 2.0 client.
type BuiltinOAuthClient struct {
	ClientID                   string
	ClientSecret               string
	AllowedRedirectURIs        []string
	AllowedRedirectURIPrefixes []string
}

// BuiltinOAuthOptions configures the self-hosted single-user OAuth 2.0 Authorization Server.
// Provide either Clients (for multiple platform-specific client_id/secret pairs) or the
// legacy single-client fields (ClientID/ClientSecret/AllowedRedirectURIs/AllowedRedirectURIPrefixes).
type BuiltinOAuthOptions struct {
	PublicURL                  string
	MCPPath                    string
	ClientID                   string
	ClientSecret               string
	AdminPassword              string
	SigningSecret              []byte
	AllowedRedirectURIs        []string
	AllowedRedirectURIPrefixes []string
	Clients                    []BuiltinOAuthClient
	ScopesSupported            []string
	AccessTokenTTL             time.Duration
	RefreshTokenTTL            time.Duration
	StateFile                  string
	TrustedProxies             []string
	ClientIPHeader             string
	Now                        func() time.Time
}

type registeredOAuthClient struct {
	clientID                string
	clientSecret            string
	allowedRedirects        map[string]struct{}
	allowedRedirectPrefixes []redirectPrefixRule
}

type redirectPrefixRule struct {
	scheme string
	host   string
	path   string
}

type authCodeRecord struct {
	ClientID      string
	RedirectURI   string
	Scope         string
	CodeChallenge string
	ExpiresAt     time.Time
}

type refreshTokenRecord struct {
	ClientID  string    `json:"client_id"`
	Scope     string    `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
}

type persistedOAuthState struct {
	RefreshTokens map[string]refreshTokenRecord `json:"refresh_tokens"`
}

type builtinAuthServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
}

type builtinTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope,omitempty"`
}

type builtinJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type builtinJWTClaims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      string `json:"aud"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope,omitempty"`
	Iat      int64  `json:"iat"`
	Nbf      int64  `json:"nbf"`
	Exp      int64  `json:"exp"`
	Jti      string `json:"jti"`
}

// BuiltinOAuthServer implements a zero-third-party single-user OAuth 2.0 Authorization Server
// and Bearer Resource Server verifier (RFC 8414 + OAuth 2.1 Authorization Code + mandatory PKCE S256
// + refresh token rotation).
type BuiltinOAuthServer struct {
	publicURL        string
	resourceURL      string
	resourceMetaURL  string
	clients          []*registeredOAuthClient
	adminPassword    string
	signingSecret    []byte
	ephemeralSigning bool
	scopesSupported  []string
	accessTokenTTL   time.Duration
	refreshTokenTTL  time.Duration
	stateFile        string
	ipResolver       *ClientIPResolver
	nowFunc          func() time.Time

	mu                 sync.Mutex
	codes              map[string]authCodeRecord
	refreshTokens      map[string]refreshTokenRecord // keyed by hex(sha256(refresh_token))
	failedLogins       map[string][]time.Time        // keyed by client IP
	globalFailedLogins []time.Time                   // global failed login timestamps across all IPs
	failedTokenReqs    map[string][]time.Time        // keyed by client IP for /oauth/token failures

	dashboardMu          sync.Mutex
	revokedDashboardJTIs map[string]int64 // dashboard session jti -> exp unix timestamp
}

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

// NewBuiltinOAuthServer constructs the built-in self-hosted OAuth 2.0 Authorization Server.
func NewBuiltinOAuthServer(opts BuiltinOAuthOptions) (*BuiltinOAuthServer, error) {
	publicURL := strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	if publicURL == "" {
		return nil, errors.New("public_url is required for built-in OAuth server")
	}
	mcpPath := strings.TrimSpace(opts.MCPPath)
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") {
		mcpPath = "/" + mcpPath
	}

	if opts.AdminPassword == "" {
		return nil, errors.New("admin password is required for built-in OAuth server")
	}

	rawClients := opts.Clients
	if len(rawClients) == 0 {
		rawClients = []BuiltinOAuthClient{{
			ClientID:                   opts.ClientID,
			ClientSecret:               opts.ClientSecret,
			AllowedRedirectURIs:        opts.AllowedRedirectURIs,
			AllowedRedirectURIPrefixes: opts.AllowedRedirectURIPrefixes,
		}}
	}

	registeredClients := make([]*registeredOAuthClient, 0, len(rawClients))
	seenClientIDs := make(map[string]struct{}, len(rawClients))
	for _, rc := range rawClients {
		cid := strings.TrimSpace(rc.ClientID)
		if cid == "" {
			return nil, errors.New("client_id is required for built-in OAuth server")
		}
		if _, dup := seenClientIDs[cid]; dup {
			return nil, fmt.Errorf("duplicate built-in OAuth client_id %q", cid)
		}
		seenClientIDs[cid] = struct{}{}

		uris := rc.AllowedRedirectURIs
		prefixes := rc.AllowedRedirectURIPrefixes
		if len(uris) == 0 && len(prefixes) == 0 {
			uris = opts.AllowedRedirectURIs
			prefixes = opts.AllowedRedirectURIPrefixes
		}

		allowedRedirects := make(map[string]struct{}, len(uris))
		for _, u := range uris {
			if trimmed := strings.TrimSpace(u); trimmed != "" {
				allowedRedirects[trimmed] = struct{}{}
			}
		}
		allowedPrefixes := make([]redirectPrefixRule, 0, len(prefixes))
		for _, rawPrefix := range prefixes {
			trimmed := strings.TrimSpace(rawPrefix)
			if trimmed == "" {
				continue
			}
			rule, err := parseRedirectPrefixRule(trimmed)
			if err != nil {
				return nil, fmt.Errorf("client %q invalid allowed_redirect_uri_prefixes entry %q: %w", cid, rawPrefix, err)
			}
			allowedPrefixes = append(allowedPrefixes, rule)
		}
		if len(allowedRedirects) == 0 && len(allowedPrefixes) == 0 {
			return nil, fmt.Errorf("client %q requires at least one allowed_redirect_uris or allowed_redirect_uri_prefixes entry", cid)
		}
		registeredClients = append(registeredClients, &registeredOAuthClient{
			clientID:                cid,
			clientSecret:            rc.ClientSecret,
			allowedRedirects:        allowedRedirects,
			allowedRedirectPrefixes: allowedPrefixes,
		})
	}

	signingSecret := append([]byte(nil), opts.SigningSecret...)
	ephemeral := false
	if len(signingSecret) == 0 {
		signingSecret = make([]byte, MinSigningSecretBytes)
		if _, err := rand.Read(signingSecret); err != nil {
			return nil, fmt.Errorf("generate ephemeral signing secret: %w", err)
		}
		ephemeral = true
	} else if len(signingSecret) < MinSigningSecretBytes {
		return nil, fmt.Errorf("built-in OAuth signing_secret must be at least %d bytes (got %d)", MinSigningSecretBytes, len(signingSecret))
	}

	accessTTL := opts.AccessTokenTTL
	if accessTTL <= 0 {
		accessTTL = time.Hour
	}
	refreshTTL := opts.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = 30 * 24 * time.Hour
	}

	scopes := make([]string, 0, len(opts.ScopesSupported))
	for _, sc := range opts.ScopesSupported {
		if trimmed := strings.TrimSpace(sc); trimmed != "" {
			scopes = append(scopes, trimmed)
		}
	}
	if len(scopes) == 0 {
		scopes = []string{"mcp"}
	}

	ipResolver, err := NewClientIPResolver(opts.TrustedProxies, opts.ClientIPHeader)
	if err != nil {
		return nil, err
	}

	nowFunc := opts.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}

	srv := &BuiltinOAuthServer{
		publicURL:        publicURL,
		ipResolver:       ipResolver,
		resourceURL:      publicURL + mcpPath,
		resourceMetaURL:  publicURL + wellKnownOAuthPR,
		clients:          registeredClients,
		adminPassword:    opts.AdminPassword,
		signingSecret:    signingSecret,
		ephemeralSigning: ephemeral,
		scopesSupported:  scopes,
		accessTokenTTL:   accessTTL,
		refreshTokenTTL:  refreshTTL,
		stateFile:        strings.TrimSpace(opts.StateFile),
		nowFunc:          nowFunc,
		codes:            make(map[string]authCodeRecord),
		refreshTokens:    make(map[string]refreshTokenRecord),
		failedLogins:     make(map[string][]time.Time),
		failedTokenReqs:  make(map[string][]time.Time),

		revokedDashboardJTIs: make(map[string]int64),
	}

	if srv.stateFile != "" {
		if err := srv.loadStateFile(); err != nil {
			return nil, fmt.Errorf("load builtin oauth state_file: %w", err)
		}
	}

	return srv, nil
}

// EphemeralSigningSecret reports whether the server generated an in-memory signing secret
// because no persistent signing_secret_env value was provided.
func (s *BuiltinOAuthServer) EphemeralSigningSecret() bool {
	return s.ephemeralSigning
}

// ResourceMetadataURL returns the RFC 9728 Protected Resource Metadata URL.
func (s *BuiltinOAuthServer) ResourceMetadataURL() string {
	return s.resourceMetaURL
}

// AuthorizationServerMetadataHandler serves RFC 8414 /.well-known/oauth-authorization-server metadata.
func (s *BuiltinOAuthServer) AuthorizationServerMetadataHandler() http.Handler {
	var hasConfidential, hasPublic bool
	for _, c := range s.clients {
		if c.clientSecret != "" {
			hasConfidential = true
		} else {
			hasPublic = true
		}
	}
	authMethods := make([]string, 0, 3)
	if hasConfidential {
		authMethods = append(authMethods, "client_secret_basic", "client_secret_post")
	}
	if hasPublic || len(authMethods) == 0 {
		authMethods = append(authMethods, "none")
	}
	meta := builtinAuthServerMetadata{
		Issuer:                            s.publicURL,
		AuthorizationEndpoint:             s.publicURL + "/oauth/authorize",
		TokenEndpoint:                     s.publicURL + "/oauth/token",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: authMethods,
		ScopesSupported:                   s.scopesSupported,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(meta)
		}
	})
}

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

	if !verifyPassword(password, s.adminPassword) {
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

// Middleware enforces Bearer authentication using tokens issued by this BuiltinOAuthServer
// and propagates the authenticated client_id via request context for telemetry and future RBAC.
func (s *BuiltinOAuthServer) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractBearerToken(r)
		if token == "" {
			writeUnauthorized(w, s.resourceMetaURL, "missing Bearer access token")
			return
		}
		claims, err := s.verifyAndParseToken(token)
		if err != nil {
			if errors.Is(err, errIdentityForbidden) {
				writeForbidden(w, err.Error())
				return
			}
			writeUnauthorized(w, s.resourceMetaURL, "invalid Bearer access token")
			return
		}
		slog.Info("built-in oauth request authenticated",
			"client_id", claims.ClientID,
			"method", r.Method,
			"path", r.URL.Path,
		)
		next.ServeHTTP(w, r.WithContext(WithBearerAuthenticated(WithOAuthClientID(r.Context(), claims.ClientID))))
	})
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

func (s *BuiltinOAuthServer) isIPRateLimited(ip string) bool {
	now := s.nowFunc()
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := filterTimestampsAfter(s.failedLogins[ip], cutoff)
	if len(kept) == 0 {
		delete(s.failedLogins, ip)
		return false
	}
	s.failedLogins[ip] = kept
	return len(kept) >= builtinRateLimitMax
}

func (s *BuiltinOAuthServer) isGlobalRateLimited() bool {
	now := s.nowFunc()
	globalCutoff := now.Add(-builtinGlobalRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.globalFailedLogins = filterTimestampsAfter(s.globalFailedLogins, globalCutoff)
	return len(s.globalFailedLogins) >= builtinGlobalRateLimitMax
}

func (s *BuiltinOAuthServer) isRateLimited(ip string) bool {
	return s.isGlobalRateLimited() || s.isIPRateLimited(ip)
}

// reserveLoginAttempt atomically checks the per-IP and global sliding windows and
// reserves a failure slot under s.mu before expensive password verification runs,
// eliminating concurrent TOCTOU bursts. Successful authentication clears the slot
// via clearFailedLogins.
func (s *BuiltinOAuthServer) reserveLoginAttempt(ip string) (ipLimited bool, globalLimited bool) {
	now := s.nowFunc()
	globalCutoff := now.Add(-builtinGlobalRateLimitWindow)
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()

	kept := filterTimestampsAfter(s.failedLogins[ip], cutoff)
	if len(kept) == 0 {
		delete(s.failedLogins, ip)
	} else {
		s.failedLogins[ip] = kept
	}
	if len(kept) >= builtinRateLimitMax {
		return true, false
	}

	s.globalFailedLogins = filterTimestampsAfter(s.globalFailedLogins, globalCutoff)
	globalLimited = len(s.globalFailedLogins) >= builtinGlobalRateLimitMax
	if !globalLimited {
		s.globalFailedLogins = append(s.globalFailedLogins, now)
	}
	recordBoundedIPFailureLocked(s.failedLogins, ip, now, cutoff)
	return false, globalLimited
}

func (s *BuiltinOAuthServer) recordFailedLogin(ip string) {
	now := s.nowFunc()
	globalCutoff := now.Add(-builtinGlobalRateLimitWindow)
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.globalFailedLogins = filterTimestampsAfter(s.globalFailedLogins, globalCutoff)
	if len(s.globalFailedLogins) < builtinGlobalRateLimitMax {
		s.globalFailedLogins = append(s.globalFailedLogins, now)
	}
	recordBoundedIPFailureLocked(s.failedLogins, ip, now, cutoff)
}

func (s *BuiltinOAuthServer) clearFailedLogins(ip string) {
	s.mu.Lock()
	delete(s.failedLogins, ip)
	// A legitimate successful authentication must immediately reset any residual
	// distributed global failure count instead of leaving an admin blackout in place.
	s.globalFailedLogins = nil
	s.mu.Unlock()
}

// reserveTokenAttempt atomically checks the per-IP token rate limit and reserves a
// failure slot under s.mu before client/token verification runs.
func (s *BuiltinOAuthServer) reserveTokenAttempt(ip string) bool {
	now := s.nowFunc()
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failedTokenReqs == nil {
		s.failedTokenReqs = make(map[string][]time.Time)
	}
	kept := filterTimestampsAfter(s.failedTokenReqs[ip], cutoff)
	if len(kept) == 0 {
		delete(s.failedTokenReqs, ip)
	} else {
		s.failedTokenReqs[ip] = kept
	}
	if len(kept) >= builtinTokenRateLimitMax {
		return true
	}
	recordBoundedIPFailureLocked(s.failedTokenReqs, ip, now, cutoff)
	return false
}

func (s *BuiltinOAuthServer) clearFailedTokenReqs(ip string) {
	s.mu.Lock()
	delete(s.failedTokenReqs, ip)
	s.mu.Unlock()
}

func recordBoundedIPFailureLocked(buckets map[string][]time.Time, ip string, now, cutoff time.Time) {
	if _, exists := buckets[ip]; !exists && len(buckets) >= builtinMaxRateLimitIPs {
		pruneBucketsLocked(buckets, cutoff)
		if len(buckets) >= builtinMaxRateLimitIPs {
			evictOldestBucketLocked(buckets)
		}
	}
	kept := filterTimestampsAfter(buckets[ip], cutoff)
	buckets[ip] = append(kept, now)
}

func pruneBucketsLocked(buckets map[string][]time.Time, cutoff time.Time) {
	for ip, list := range buckets {
		kept := filterTimestampsAfter(list, cutoff)
		if len(kept) == 0 {
			delete(buckets, ip)
		} else {
			buckets[ip] = kept
		}
	}
}

func evictOldestBucketLocked(buckets map[string][]time.Time) {
	var oldestIP string
	var oldestTime time.Time
	first := true
	for ip, list := range buckets {
		var latest time.Time
		if len(list) > 0 {
			latest = list[len(list)-1]
		}
		if first || latest.Before(oldestTime) {
			oldestIP = ip
			oldestTime = latest
			first = false
		}
	}
	if !first {
		delete(buckets, oldestIP)
	}
}

func filterTimestampsAfter(list []time.Time, cutoff time.Time) []time.Time {
	if len(list) == 0 {
		return nil
	}
	out := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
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

func (s *BuiltinOAuthServer) loadStateFile() error {
	raw, err := os.ReadFile(s.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var st persistedOAuthState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	now := s.nowFunc()
	for h, rec := range st.RefreshTokens {
		if now.Before(rec.ExpiresAt) {
			s.refreshTokens[h] = rec
		}
	}
	return nil
}

func (s *BuiltinOAuthServer) saveStateFileLocked() error {
	if s.stateFile == "" {
		return nil
	}
	dir := filepath.Dir(s.stateFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(persistedOAuthState{RefreshTokens: s.refreshTokens}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oauth-state-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	//Why: Sync the temp file before closing and renaming so a sudden crash or power loss
	// cannot persist an empty/truncated OAuth state file that would fail-closed on restart.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.stateFile); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if df, derr := os.Open(dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func verifyPKCES256(verifier, expectedChallenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return constantTimeSecretEqual(computed, expectedChallenge)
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

func (s *BuiltinOAuthServer) clientIP(r *http.Request) string {
	if s != nil && s.ipResolver != nil {
		return s.ipResolver.ClientIP(r)
	}
	return extractRemoteHost(r.RemoteAddr)
}

func displayRedirectHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

func setOAuthSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Omit form-action intentionally (W3C CSP Issue #8): Chromium enforces form-action across
	// every hop in a form-triggered 302 redirect chain, which breaks OAuth clients whose callback
	// endpoint performs a secondary redirect (e.g. oauth-redirect.googleusercontent.com -> gemini.google.com).
	// default-src 'none' blocks all scripts/XSS and frame-ancestors 'none' blocks clickjacking.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'")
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

func writeOAuthTokenError(w http.ResponseWriter, status int, errCode, errDesc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": errDesc,
	})
}

// CheckWeakPassword inspects a plaintext password for obviously weak or placeholder values
// so startup logs can warn operators without breaking existing deployments.
func CheckWeakPassword(password string) (bool, string) {
	trimmed := strings.TrimSpace(password)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "sha256:") || strings.HasPrefix(lower, "pbkdf2-sha256:") {
		return false, ""
	}
	switch lower {
	case "password", "admin", "secret", "changeme", "change-me", "change_me",
		"replace-me", "replace_me", "default", "test", "letmein", "qwerty",
		"123456", "12345678", "1234567890", "123456789012", "workspace-mcp",
		"your-password-here", "your-admin-password":
		return true, "matches a common weak or placeholder password"
	}
	if strings.Contains(lower, "changeme") || strings.Contains(lower, "replace-me") || strings.Contains(lower, "change-me") {
		return true, "contains a placeholder token (e.g. changeme / replace-me)"
	}
	if len([]rune(password)) < MinRecommendedPasswordRunes {
		return true, fmt.Sprintf("shorter than %d characters", MinRecommendedPasswordRunes)
	}
	return false, ""
}

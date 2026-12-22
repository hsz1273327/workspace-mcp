package security

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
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
	builtinMaxStateFileBytes     = 4 << 20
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
	RefreshTokens        map[string]refreshTokenRecord `json:"refresh_tokens"`
	RevokedDashboardJTIs map[string]int64              `json:"revoked_dashboard_jtis,omitempty"`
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

func (s *BuiltinOAuthServer) loadStateFile() error {
	cleaned := filepath.Clean(strings.TrimSpace(s.stateFile))
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("state_file %q must be an absolute path", s.stateFile)
	}
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return fmt.Errorf("state_file %q must reference a file", s.stateFile)
	}
	//Why: Reject a symlinked parent directory or symlinked/over-permissive state_file
	// and read via fd-pinned SafeRoot (O_NOFOLLOW + RegularOnly + bounded size) so
	// untrusted co-tenants cannot swap or plant refresh token hashes via symlinks/FIFOs.
	if dirInfo, lerr := os.Lstat(dir); lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return lerr
	} else if dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state_file parent directory %q must not be a symlink", dir)
	}
	root, err := OpenSafeRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()

	f, err := OpenReadOnlyInRoot(root, base, SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		DenyHardlinks:  true,
		MaxBytes:       builtinMaxStateFileBytes,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("state_file %q has overly permissive mode %04o (group/other permissions must be 0, e.g. 0600)", s.stateFile, info.Mode().Perm())
	}
	if !fileOwnedByCurrentUser(info) {
		return fmt.Errorf("state_file %q must be owned by the current process user", s.stateFile)
	}
	if info.Size() > builtinMaxStateFileBytes {
		return fmt.Errorf("state_file %q: %w", s.stateFile, ErrFileTooLarge)
	}
	raw, err := io.ReadAll(io.LimitReader(f, builtinMaxStateFileBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > builtinMaxStateFileBytes {
		return fmt.Errorf("state_file %q: %w", s.stateFile, ErrFileTooLarge)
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
	nowUnix := now.Unix()
	if s.revokedDashboardJTIs == nil {
		s.revokedDashboardJTIs = make(map[string]int64)
	}
	for jti, exp := range st.RevokedDashboardJTIs {
		if jti != "" && exp > nowUnix {
			s.revokedDashboardJTIs[jti] = exp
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
	//Why: Snapshot active dashboard revocations under s.dashboardMu (always acquired after s.mu)
	// so logout revocations survive server restarts when a persistent signing secret is configured.
	now := time.Now()
	if s.nowFunc != nil {
		now = s.nowFunc()
	}
	nowUnix := now.Unix()
	var revokedCopy map[string]int64
	s.dashboardMu.Lock()
	s.pruneRevokedDashboardJTIsLocked(nowUnix)
	if len(s.revokedDashboardJTIs) > 0 {
		revokedCopy = make(map[string]int64, len(s.revokedDashboardJTIs))
		for jti, exp := range s.revokedDashboardJTIs {
			revokedCopy[jti] = exp
		}
	}
	s.dashboardMu.Unlock()
	raw, err := json.MarshalIndent(persistedOAuthState{
		RefreshTokens:        s.refreshTokens,
		RevokedDashboardJTIs: revokedCopy,
	}, "", "  ")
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

func (s *BuiltinOAuthServer) clientIP(r *http.Request) string {
	if s != nil && s.ipResolver != nil {
		return s.ipResolver.ClientIP(r)
	}
	return extractRemoteHost(r.RemoteAddr)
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

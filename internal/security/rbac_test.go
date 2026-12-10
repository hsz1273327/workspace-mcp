package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestClientAuthorizerRolesAndOverrides(t *testing.T) {
	authz, err := NewClientAuthorizer(map[string]ClientPolicy{
		"reader": {
			Role:            RoleReadOnly,
			AllowedProjects: []string{"github.com/org/repo-a"},
		},
		"dev": {
			Role:            RoleDeveloper,
			DeniedTools:     []string{"devcontainer_control"},
			AllowedProjects: []string{"github.com/org"},
		},
		"admin": {
			Role:        RoleAdmin,
			DeniedTools: []string{"clone_repo"},
		},
		"custom": {
			AllowedTools: []string{"list_workspaces", "read_file", "run_bash"},
			DeniedTools:  []string{"run_bash"},
		},
		"legacy-open": {},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer failed: %v", err)
	}

	// Empty client_id (non-builtin OAuth / Cloudflare Access / local bypass) passes through
	if !authz.AllowTool("", "run_control_cli") {
		t.Error("expected empty client_id to be allowed")
	}
	if !authz.AllowProject("", "github.com/any/repo") {
		t.Error("expected empty client_id project check to be allowed")
	}

	// Unknown non-empty client_id fails closed
	if authz.AllowTool("unknown-client", "list_workspaces") {
		t.Error("expected unknown client_id to fail closed on AllowTool")
	}
	if authz.AllowProject("unknown-client", "github.com/org/repo-a") {
		t.Error("expected unknown client_id to fail closed on AllowProject")
	}
	if !authz.HasProjectRestriction("unknown-client") {
		t.Error("expected unknown client_id to report project restriction")
	}

	// readonly role
	for _, allowed := range []string{"list_workspaces", "list_dir", "read_file", "read_image", "read_audio", "search_code", "git_status", "list_inbox", "list_bg", "poll_bg", "wait_bg"} {
		if !authz.AllowTool("reader", allowed) {
			t.Errorf("expected readonly client to allow %q", allowed)
		}
	}
	for _, denied := range []string{"run_bash", "run_python", "run_control_cli", "clone_repo", "start_bg", "kill_bg", "devcontainer_control", "import_asset", "sync_inbox", "create_preview_link"} {
		if authz.AllowTool("reader", denied) {
			t.Errorf("expected readonly client to deny %q", denied)
		}
	}
	if !authz.AllowProject("reader", "github.com/org/repo-a") {
		t.Error("expected reader to access github.com/org/repo-a")
	}
	if authz.AllowProject("reader", "github.com/org/repo-b") {
		t.Error("expected reader to be denied github.com/org/repo-b")
	}

	// developer role + denied_tools
	if !authz.AllowTool("dev", "run_bash") || !authz.AllowTool("dev", "create_preview_link") {
		t.Error("expected developer to allow run_bash and create_preview_link")
	}
	if authz.AllowTool("dev", "devcontainer_control") {
		t.Error("expected denied_tools to override developer role for devcontainer_control")
	}
	if authz.AllowTool("dev", "run_control_cli") || authz.AllowTool("dev", "clone_repo") {
		t.Error("expected developer role to deny run_control_cli and clone_repo")
	}
	if !authz.AllowProject("dev", "github.com/org/repo-b") || authz.AllowProject("dev", "github.com/other/repo") {
		t.Error("expected developer project prefix github.com/org to match org repos only")
	}

	// admin role + denied_tools
	if !authz.AllowTool("admin", "run_control_cli") {
		t.Error("expected admin to allow run_control_cli")
	}
	if authz.AllowTool("admin", "clone_repo") {
		t.Error("expected denied_tools to override admin role for clone_repo")
	}

	// custom allowed_tools + denied_tools (deny wins)
	if !authz.AllowTool("custom", "read_file") {
		t.Error("expected custom client to allow read_file")
	}
	if authz.AllowTool("custom", "run_bash") {
		t.Error("expected denied_tools to win over allowed_tools for run_bash")
	}
	if authz.AllowTool("custom", "list_dir") {
		t.Error("expected custom client to deny tools not in allowed_tools")
	}

	// legacy-open (no RBAC fields specified)
	if !authz.AllowTool("legacy-open", "run_control_cli") || !authz.AllowProject("legacy-open", "github.com/any/repo") {
		t.Error("expected client without RBAC restrictions to retain full access")
	}
	if authz.HasProjectRestriction("legacy-open") {
		t.Error("expected client without allowed_projects not to report project restriction")
	}
}

func TestNewClientAuthorizerValidationErrors(t *testing.T) {
	cases := []struct {
		name     string
		policies map[string]ClientPolicy
	}{
		{
			name:     "empty client_id",
			policies: map[string]ClientPolicy{"  ": {Role: RoleReadOnly}},
		},
		{
			name:     "invalid role",
			policies: map[string]ClientPolicy{"c1": {Role: "superuser"}},
		},
		{
			name:     "both role and allowed_tools",
			policies: map[string]ClientPolicy{"c1": {Role: RoleReadOnly, AllowedTools: []string{"read_file"}}},
		},
		{
			name:     "unknown allowed_tools",
			policies: map[string]ClientPolicy{"c1": {AllowedTools: []string{"not_a_tool"}}},
		},
		{
			name:     "unknown denied_tools",
			policies: map[string]ClientPolicy{"c1": {DeniedTools: []string{"not_a_tool"}}},
		},
		{
			name:     "invalid allowed_projects",
			policies: map[string]ClientPolicy{"c1": {AllowedProjects: []string{"github.com/org/repo/extra"}}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClientAuthorizer(tc.policies); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestMultiAuthVerifierPropagatesBuiltinOAuthClientID(t *testing.T) {
	cfVerifier, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain: "https://team.cloudflareaccess.com",
		Audience:   "cf-aud",
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}

	builtinSrv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		MCPPath:       "/mcp",
		AdminPassword: "owner-password",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Clients: []BuiltinOAuthClient{
			{
				ClientID:            "chatgpt-readonly",
				ClientSecret:        "secret-ro",
				AllowedRedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
			},
		},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	multi, err := NewMultiAuthVerifier(cfVerifier, builtinSrv)
	if err != nil {
		t.Fatalf("NewMultiAuthVerifier: %v", err)
	}

	codeVerifier := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	tokenResp := mintTestBuiltinOAuthToken(t, builtinSrv, "chatgpt-readonly", "secret-ro", "https://chatgpt.com/connector_platform_oauth_redirect", codeVerifier)

	var seenClientID string
	protected := multi.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenClientID = OAuthClientIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+tokenResp)
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from MultiAuthVerifier, got %d body=%s", rec.Code, rec.Body.String())
	}
	if seenClientID != "chatgpt-readonly" {
		t.Fatalf("expected OAuthClientIDFromContext=%q through MultiAuthVerifier, got %q", "chatgpt-readonly", seenClientID)
	}
}

func mintTestBuiltinOAuthToken(t *testing.T, srv *BuiltinOAuthServer, clientID, clientSecret, redirectURI, verifier string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-multi"},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
	getRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /oauth/authorize failed: %d", getRec.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrfCookie = c
			break
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing CSRF cookie")
	}

	form := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st-multi"},
		"csrf_token":            {csrfCookie.Value},
		"password":              {"owner-password"},
	}
	postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(csrfCookie)
	postRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusFound {
		t.Fatalf("POST /oauth/authorize failed: %d body=%s", postRec.Code, postRec.Body.String())
	}
	loc, err := url.Parse(postRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code in redirect %q", loc.String())
	}

	tokenForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("POST /oauth/token failed: %d body=%s", tokRec.Code, tokRec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(tokRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode token json: %v", err)
	}
	tok, _ := resp["access_token"].(string)
	if tok == "" {
		t.Fatalf("missing access_token in response: %+v", resp)
	}
	return tok
}

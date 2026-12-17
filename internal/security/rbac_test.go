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
	// Unique developer + multiple reviewers + read-only custom allowed_tools client
	authz, err := NewClientAuthorizer(map[string]ClientPolicy{
		"reviewer-a": {
			Role:            RoleReviewer,
			AllowedProjects: []string{"github.com/org/repo-a"},
		},
		"reviewer-b": {
			Role: RoleReviewer,
		},
		"dev": {
			Role:            RoleDeveloper,
			DeniedTools:     []string{"devcontainer_control", "clone_repo"},
			AllowedProjects: []string{"github.com/org"},
		},
		"custom-ro": {
			AllowedTools: []string{"list_workspaces", "read_file", "run_bash"},
			DeniedTools:  []string{"run_bash"}, // effective tool set is read-only
		},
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

	// reviewer role
	for _, allowed := range []string{"list_workspaces", "list_dir", "read_file", "read_media", "search_code", "git_status", "shared_assets", "bg_task", "create_preview_link"} {
		if !authz.AllowTool("reviewer-a", allowed) {
			t.Errorf("expected reviewer client to allow %q", allowed)
		}
	}
	for _, denied := range []string{"apply_patch", "run_bash", "run_python", "run_control_cli", "clone_repo", "start_bg", "devcontainer_control"} {
		if authz.AllowTool("reviewer-a", denied) {
			t.Errorf("expected reviewer client to deny %q", denied)
		}
	}
	if authz.AllowWrite("reviewer-a") {
		t.Error("expected reviewer client to have AllowWrite=false")
	}
	if authz.AllowSharedSpaceWrite("reviewer-a") {
		t.Error("expected reviewer client to have AllowSharedSpaceWrite=false")
	}
	if !authz.AllowProject("reviewer-a", "github.com/org/repo-a") {
		t.Error("expected reviewer-a to access github.com/org/repo-a")
	}
	if authz.AllowProject("reviewer-a", "github.com/org/repo-b") {
		t.Error("expected reviewer-a to be denied github.com/org/repo-b")
	}

	// developer role includes control-plane CLI and workspace dev tools; denied_tools still wins
	if !authz.AllowTool("dev", "run_bash") || !authz.AllowTool("dev", "create_preview_link") || !authz.AllowTool("dev", "run_control_cli") {
		t.Error("expected developer to allow run_bash, create_preview_link, and run_control_cli")
	}
	if authz.AllowTool("dev", "devcontainer_control") || authz.AllowTool("dev", "clone_repo") {
		t.Error("expected denied_tools to override developer role for devcontainer_control and clone_repo")
	}
	if !authz.AllowProject("dev", "github.com/org/repo-b") || authz.AllowProject("dev", "github.com/other/repo") {
		t.Error("expected developer project prefix github.com/org to match org repos only")
	}

	// custom allowed_tools + denied_tools (deny wins)
	if !authz.AllowTool("custom-ro", "read_file") {
		t.Error("expected custom-ro client to allow read_file")
	}
	if authz.AllowTool("custom-ro", "run_bash") {
		t.Error("expected denied_tools to win over allowed_tools for run_bash")
	}
	if authz.AllowTool("custom-ro", "list_dir") {
		t.Error("expected custom-ro client to deny tools not in allowed_tools")
	}

	// Single legacy-open client (no RBAC fields specified) retains full non-outbox access
	legacyAuthz, err := NewClientAuthorizer(map[string]ClientPolicy{"legacy-open": {}})
	if err != nil {
		t.Fatalf("legacy single-client NewClientAuthorizer failed: %v", err)
	}
	if !legacyAuthz.AllowTool("legacy-open", "run_control_cli") || !legacyAuthz.AllowProject("legacy-open", "github.com/any/repo") {
		t.Error("expected single legacy client without RBAC restrictions to retain full access")
	}
	if legacyAuthz.HasProjectRestriction("legacy-open") {
		t.Error("expected client without allowed_projects not to report project restriction")
	}

	// Zero write clients (all reviewers) is permitted
	if _, err := NewClientAuthorizer(map[string]ClientPolicy{
		"rev-1": {Role: RoleReviewer},
		"rev-2": {Role: RoleReviewer},
	}); err != nil {
		t.Fatalf("expected all-reviewer configuration to succeed, got: %v", err)
	}
}

func TestNewClientAuthorizerValidationErrors(t *testing.T) {
	cases := []struct {
		name     string
		policies map[string]ClientPolicy
	}{
		{
			name:     "empty client_id",
			policies: map[string]ClientPolicy{"  ": {Role: RoleReviewer}},
		},
		{
			name:     "invalid role",
			policies: map[string]ClientPolicy{"c1": {Role: "superuser"}},
		},
		{
			name:     "both role and allowed_tools",
			policies: map[string]ClientPolicy{"c1": {Role: RoleReviewer, AllowedTools: []string{"read_file"}}},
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
		{
			name:     "removed role admin rejected",
			policies: map[string]ClientPolicy{"c1": {Role: "admin"}},
		},
		{
			name:     "removed role readonly rejected",
			policies: map[string]ClientPolicy{"c1": {Role: "readonly"}},
		},
		{
			name: "two developers rejected",
			policies: map[string]ClientPolicy{
				"dev-1": {Role: RoleDeveloper},
				"dev-2": {Role: RoleDeveloper},
			},
		},
		{
			name: "developer plus write-capable allowed_tools rejected",
			policies: map[string]ClientPolicy{
				"dev-1":  {Role: RoleDeveloper},
				"custom": {AllowedTools: []string{"read_file", "run_bash"}},
			},
		},
		{
			name: "two legacy omitted-role clients rejected",
			policies: map[string]ClientPolicy{
				"c1": {},
				"c2": {},
			},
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
		"decision":              {"approve"},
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

func TestClientAuthorizerMaxBGWaitTimeout(t *testing.T) {
	var nilAuthz *ClientAuthorizer
	if got := nilAuthz.MaxBGWaitTimeout("client-a"); got != 0 {
		t.Fatalf("nil authorizer MaxBGWaitTimeout = %v, want 0", got)
	}

	authz, err := NewClientAuthorizer(map[string]ClientPolicy{
		"gemini-web": {
			Role:             RoleDeveloper,
			MaxBGWaitTimeout: 15 * time.Second,
		},
		"reviewer": {
			Role: RoleReviewer,
		},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer failed: %v", err)
	}

	if got := authz.MaxBGWaitTimeout("gemini-web"); got != 15*time.Second {
		t.Fatalf("gemini-web MaxBGWaitTimeout = %v, want 15s", got)
	}
	if got := authz.MaxBGWaitTimeout("reviewer"); got != 0 {
		t.Fatalf("reviewer MaxBGWaitTimeout = %v, want 0", got)
	}
	if got := authz.MaxBGWaitTimeout(""); got != 0 {
		t.Fatalf("empty client_id MaxBGWaitTimeout = %v, want 0", got)
	}
	if got := authz.MaxBGWaitTimeout("unknown-client"); got != 0 {
		t.Fatalf("unknown client MaxBGWaitTimeout = %v, want 0", got)
	}
}

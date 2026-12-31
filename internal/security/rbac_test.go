package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func mustResolveAuthz(t *testing.T, mutate func(cfg *config.Config)) *ClientAuthorizer {
	t.Helper()
	cfg := config.Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
	if mutate != nil {
		mutate(cfg)
	}
	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("config.Resolve failed: %v", err)
	}
	authz, err := NewAuthorizerFromPlan(plan)
	if err != nil {
		t.Fatalf("NewAuthorizerFromPlan failed: %v", err)
	}
	return authz
}

func resolveAuthzErr(t *testing.T, mutate func(cfg *config.Config)) error {
	t.Helper()
	cfg := config.Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
	if mutate != nil {
		mutate(cfg)
	}
	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("unexpected Stage A error: %v", err)
	}
	_, err = NewAuthorizerFromPlan(plan)
	return err
}

func TestClientAuthorizer_NilAndZeroFailClosed(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		a    *ClientAuthorizer
	}{
		{name: "nil", a: nil},
		{name: "zero", a: &ClientAuthorizer{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.a.TrustMode() != TrustModeUnknown {
				t.Fatalf("expected TrustModeUnknown, got %v", tc.a.TrustMode())
			}
			if tc.a.AuthorizeTool(ctx, "read_file") {
				t.Fatal("expected AuthorizeTool=false")
			}
			if tc.a.AuthorizeProject(ctx, "github.com/org/repo") {
				t.Fatal("expected AuthorizeProject=false")
			}
			if !tc.a.HasProjectRestriction(ctx) {
				t.Fatal("expected HasProjectRestriction=true")
			}
			if tc.a.MaxBGWaitTimeout(ctx) != 0 {
				t.Fatal("expected MaxBGWaitTimeout=0")
			}
			if tc.a.AuthorizeSharedSpaceWrite(ctx) || tc.a.AuthorizeBuiltinWrite(ctx) || tc.a.AuthorizeSideloadWrite(ctx, "write_api") {
				t.Fatal("expected all write checks false")
			}
			if _, err := tc.a.AuthorizeTaskSubmit(ctx, TaskScope{Kind: TaskScopeProject, Project: "github.com/org/repo"}, "start_bg"); err == nil {
				t.Fatal("expected AuthorizeTaskSubmit error")
			}
			if tc.a.AllowTaskScope(ctx, TaskScope{Kind: TaskScopeProject, Project: "github.com/org/repo"}) {
				t.Fatal("expected AllowTaskScope=false")
			}
			if tc.a.CanKillTask(ctx, TaskScope{Kind: TaskScopeProject, Project: "github.com/org/repo"}, "start_bg") {
				t.Fatal("expected CanKillTask=false")
			}
		})
	}

	if _, err := NewAuthorizerFromPolicyView(config.PolicyView{}); err == nil {
		t.Fatal("expected error for zero PolicyView{}")
	}
	if _, err := NewAuthorizerFromPlan(nil); err == nil {
		t.Fatal("expected error for nil RuntimePlan")
	}
}

func TestClientAuthorizer_TrustModesAndDomainSplit(t *testing.T) {
	// DeploymentWide (local_dev_bypass)
	wide := mustResolveAuthz(t, func(cfg *config.Config) {
		cfg.Auth.LocalDevBypass = true
		cfg.Auth.OAuth.Builtin.Clients = nil
	})
	if wide.TrustMode() != TrustDeploymentWide {
		t.Fatalf("expected TrustDeploymentWide, got %v", wide.TrustMode())
	}
	if !wide.AuthorizeTool(context.Background(), "run_bash") || !wide.AuthorizeBuiltinWrite(context.Background()) {
		t.Fatal("expected TrustDeploymentWide to allow enabled built-in tools")
	}

	// MultiClient with developer + reviewer + public GET custom API + private/secret custom API
	authz := mustResolveAuthz(t, func(cfg *config.Config) {
		cfg.Sideload.Assets.InboxDir = t.TempDir()
		cfg.Sideload.Assets.OutboxDir = t.TempDir()
		cfg.Sideload.Subagent.Enabled = true
		cfg.Sideload.Subagent.ReviewEnabled = true
		cfg.Sideload.Subagent.DispatchEnabled = true
		cfg.Sideload.Subagent.DockerImage = "pi:latest"
		cfg.Sideload.CustomAPITools = []config.CustomAPIToolConfig{
			{
				ToolName:         "public_docs",
				URL:              "https://docs.example.com/api",
				Description:      "Public read-only docs",
				Timeout:          config.Duration{Duration: 10 * time.Second},
				MaxRequestBytes:  1024,
				MaxResponseBytes: 4096,
				MaxConcurrent:    2,
				Endpoints: []config.CustomAPIEndpointConfig{{
					Name:   "get_doc",
					Path:   "/doc",
					Method: "GET",
				}},
			},
			{
				ToolName:         "secret_api",
				URL:              "https://api.example.com",
				Description:      "Secret-bearing read-only API",
				Timeout:          config.Duration{Duration: 10 * time.Second},
				MaxRequestBytes:  1024,
				MaxResponseBytes: 4096,
				MaxConcurrent:    2,
				Endpoints: []config.CustomAPIEndpointConfig{{
					Name:       "get_secret",
					Path:       "/secret",
					Method:     "GET",
					HeadersEnv: map[string]string{"Authorization": "SECRET_API_TOKEN"},
				}},
			},
		}

		dev := config.DefaultClientConfig()
		dev.Role = RoleDeveloper
		dev.AllowSharedSpaceWrite = true
		dev.AllowSubagentReview = true
		dev.AllowSubagentDispatch = true
		dev.MaxBGWaitTimeout = config.Duration{Duration: 15 * time.Second}

		rev := config.DefaultClientConfig()
		rev.Role = RoleReviewer
		rev.AllowSubagentReview = true
		rev.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/org/repo-a"})

		mixedOnly := config.DefaultClientConfig()
		mixedOnly.AllowedTools = config.AllowlistFromSlice([]string{"git_workflow", "forge_workflow", "bg_task"})

		cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
			"dev":        dev,
			"rev":        rev,
			"mixed-only": mixedOnly,
		}
	})

	if authz.TrustMode() != TrustMultiClient {
		t.Fatalf("expected TrustMultiClient, got %v", authz.TrustMode())
	}

	// Missing/unknown client in ctx must fail closed.
	if authz.AuthorizeTool(context.Background(), "read_file") {
		t.Fatal("expected missing client_id to fail closed")
	}
	unknownCtx := WithOAuthClientID(context.Background(), "unknown")
	if authz.AuthorizeTool(unknownCtx, "read_file") {
		t.Fatal("expected unknown client_id to fail closed")
	}

	devCtx := WithOAuthClientID(context.Background(), "dev")
	revCtx := WithOAuthClientID(context.Background(), "rev")
	mixedCtx := WithOAuthClientID(context.Background(), "mixed-only")

	// Implicit sideload inheritance: dev gets public_docs, NOT secret_api.
	if !authz.AuthorizeTool(devCtx, "public_docs") {
		t.Fatal("expected dev to implicitly inherit public_docs")
	}
	if authz.AuthorizeTool(devCtx, "secret_api") {
		t.Fatal("expected dev NOT to implicitly inherit secret_api")
	}
	if !authz.AuthorizeBuiltinWrite(devCtx) || !authz.AuthorizeSharedSpaceWrite(devCtx) {
		t.Fatal("expected dev to have builtin write and shared space write")
	}
	if authz.MaxBGWaitTimeout(devCtx) != 15*time.Second {
		t.Fatalf("expected dev MaxBGWaitTimeout=15s, got %v", authz.MaxBGWaitTimeout(devCtx))
	}

	// Reviewer gets read_file + review_code, NOT run_bash, NOT public_docs (no implicit inheritance).
	if !authz.AuthorizeTool(revCtx, "read_file") || !authz.AuthorizeTool(revCtx, "review_code") {
		t.Fatal("expected rev to access read_file and review_code")
	}
	if authz.AuthorizeTool(revCtx, "run_bash") || authz.AuthorizeTool(revCtx, "public_docs") {
		t.Fatal("expected rev NOT to access run_bash or implicitly inherit public_docs")
	}
	if authz.AuthorizeBuiltinWrite(revCtx) || authz.AuthorizeSharedSpaceWrite(revCtx) {
		t.Fatal("expected rev to have zero write capabilities")
	}
	if !authz.AuthorizeProject(revCtx, "github.com/org/repo-a") || authz.AuthorizeProject(revCtx, "github.com/org/repo-b") {
		t.Fatal("expected rev project allowlist enforcement")
	}

	// AccessMixed-only client must NOT receive hasBuiltinWrite=true and must NOT implicitly inherit public_docs.
	if !authz.AuthorizeTool(mixedCtx, "git_workflow") {
		t.Fatal("expected mixed-only to access git_workflow")
	}
	if authz.AuthorizeBuiltinWrite(mixedCtx) {
		t.Fatal("expected AccessMixed-only client to have AuthorizeBuiltinWrite=false")
	}
	if authz.AuthorizeTool(mixedCtx, "public_docs") {
		t.Fatal("expected explicit allowed_tools client NOT to implicitly inherit public_docs")
	}
}

func TestStageB_ValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(cfg *config.Config)
		wantErr string
	}{
		{
			name: "invalid role",
			mutate: func(cfg *config.Config) {
				c := config.DefaultClientConfig()
				c.Role = "superadmin"
				cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": c}
			},
			wantErr: "role",
		},
		{
			name: "role plus explicit empty allowed_tools rejected",
			mutate: func(cfg *config.Config) {
				c := config.DefaultClientConfig()
				c.Role = RoleReviewer
				c.AllowedTools = config.DenyAllAllowlist()
				cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": c}
			},
			wantErr: "cannot set both role",
		},
		{
			name: "sideload tool in allowed_tools rejected",
			mutate: func(cfg *config.Config) {
				api := config.DefaultCustomAPITool()
				api.ToolName = "write_api"
				api.URL = "https://api.example.com"
				api.Endpoints = []config.CustomAPIEndpointConfig{{Name: "run", Method: "POST", Path: "/run"}}
				cfg.Sideload.CustomAPITools = []config.CustomAPIToolConfig{api}
				c := config.DefaultClientConfig()
				c.AllowedTools = config.AllowlistFromSlice([]string{"write_api"})
				cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": c}
			},
			wantErr: "sideload domain",
		},
		{
			name: "builtin tool in sideload_allowed_tools rejected",
			mutate: func(cfg *config.Config) {
				c := config.DefaultClientConfig()
				c.SideloadAllowedTools = config.AllowlistFromSlice([]string{"read_file"})
				cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": c}
			},
			wantErr: "built-in domain",
		},
		{
			name: "reviewer with write sideload tool rejected",
			mutate: func(cfg *config.Config) {
				api := config.DefaultCustomAPITool()
				api.ToolName = "write_api"
				api.URL = "https://api.example.com"
				api.Endpoints = []config.CustomAPIEndpointConfig{{Name: "run", Method: "POST", Path: "/run"}}
				cfg.Sideload.CustomAPITools = []config.CustomAPIToolConfig{api}
				c := config.DefaultClientConfig()
				c.Role = RoleReviewer
				c.SideloadAllowedTools = config.AllowlistFromSlice([]string{"write_api"})
				cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": c}
			},
			wantErr: "non-read-only sideload",
		},
		{
			name: "two write-capable clients rejected",
			mutate: func(cfg *config.Config) {
				api := config.DefaultCustomAPITool()
				api.ToolName = "write_api"
				api.URL = "https://api.example.com"
				api.Endpoints = []config.CustomAPIEndpointConfig{{Name: "run", Method: "POST", Path: "/run"}}
				cfg.Sideload.CustomAPITools = []config.CustomAPIToolConfig{api}
				c1 := config.DefaultClientConfig()
				c1.Role = RoleDeveloper
				c2 := config.DefaultClientConfig()
				c2.AllowedTools = config.AllowlistFromSlice([]string{"read_file", "bg_task"})
				c2.SideloadAllowedTools = config.AllowlistFromSlice([]string{"write_api"})
				cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{"c1": c1, "c2": c2}
			},
			wantErr: "at most one write-capable client",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := resolveAuthzErr(t, tc.mutate)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestMultiAuthVerifier_PropagatesBuiltinOAuthClientID(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		AdminPassword: "owner-pass",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Clients: []BuiltinOAuthClient{{
			ClientID:            "chatgpt-readonly",
			AllowedRedirectURIs: []string{"https://chatgpt.com/cb"},
		}},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	tok, err := srv.signAccessToken("chatgpt-readonly", "mcp", time.Now())
	if err != nil {
		t.Fatalf("issueAccessToken: %v", err)
	}

	var seenClientID string
	multi, err := NewMultiAuthVerifier(&CFJWTVerifier{}, srv)
	if err != nil {
		t.Fatalf("NewMultiAuthVerifier: %v", err)
	}
	mw := multi.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenClientID = OAuthClientIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if seenClientID != "chatgpt-readonly" {
		t.Fatalf("expected OAuthClientIDFromContext=%q, got %q", "chatgpt-readonly", seenClientID)
	}
}

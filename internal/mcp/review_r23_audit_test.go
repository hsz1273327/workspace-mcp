package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type r23BearerStubMiddleware struct{}

func (s *r23BearerStubMiddleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := security.WithProvenance(security.WithBearerAuthenticated(security.WithOAuthClientID(r.Context(), "bearer-client")), security.ProvenanceBearer)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func TestTasksUIWithAuth_CFHTMLBranchPropagatesBearerStatus(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Server.TasksUIEnabled = true
	deps.Config.Server.TasksPath = "/tasks"
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "both"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:  "builtin",
		PublicURL: "https://mcp.example.com",
		Builtin: config.BuiltinOAuthConfig{
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
		},
	}
	builtinOAuth, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "default-client",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	pipeline, err := security.NewRouteAuthPipeline(security.RouteAuthPipelineConfig{
		LocalDevBypass:  false,
		Auth:            &r23BearerStubMiddleware{},
		OAuthServer:     builtinOAuth,
		AllowCFInBoth:   true,
		ExpectedOrigins: []string{"https://mcp.example.com"},
	})
	if err != nil {
		t.Fatalf("NewRouteAuthPipeline: %v", err)
	}

	var gotClientID string
	var gotBearer bool
	wrapped, err := pipeline.Wrap(security.RouteAuthConfig{
		Mode:             security.AuthModeDashboard,
		UnauthRedirectTo: "/tasks/login",
	}, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotClientID = security.OAuthClientIDFromContext(r.Context())
		gotBearer = security.IsBearerAuthenticated(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	req.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "stale.cf.jwt"})
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || gotClientID != "bearer-client" || !gotBearer {
		t.Fatalf("expected 200 with clientID=bearer-client and isBearerAuth=true, got status=%d clientID=%q isBearerAuth=%v", rec.Code, gotClientID, gotBearer)
	}
}

package mcp

import (
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	testAuthzPlansMu sync.Mutex
	testAuthzPlans   = map[*security.ClientAuthorizer]*config.RuntimePlan{}
)

func registerTestAuthorizerPlan(t *testing.T, authz *security.ClientAuthorizer, plan *config.RuntimePlan) {
	t.Helper()
	testAuthzPlansMu.Lock()
	testAuthzPlans[authz] = plan
	testAuthzPlansMu.Unlock()
	t.Cleanup(func() {
		testAuthzPlansMu.Lock()
		delete(testAuthzPlans, authz)
		testAuthzPlansMu.Unlock()
	})
}

func wireTestPlan(t *testing.T, deps Dependencies) Dependencies {
	t.Helper()
	if deps.Plan != nil && deps.Authorizer != nil {
		return deps
	}
	if deps.Authorizer != nil && deps.Plan == nil {
		testAuthzPlansMu.Lock()
		p := testAuthzPlans[deps.Authorizer]
		testAuthzPlansMu.Unlock()
		if p != nil {
			deps.Plan = p
			return deps
		}
	}
	var cfg *config.Config
	if deps.Config != nil {
		cp := *deps.Config
		cfg = &cp
	} else {
		cfg = config.Default()
		cfg.Auth.LocalDevBypass = true
	}
	if strings.TrimSpace(cfg.Workspace.Root) == "" {
		cfg.Workspace.Root = t.TempDir()
	}
	// If the test constructed a bare Config literal without Auth settings, enable LocalDevBypass
	// so config.Resolve succeeds without requiring real OAuth/CF configuration.
	if !cfg.Auth.LocalDevBypass &&
		strings.TrimSpace(cfg.Auth.OAuth.PublicURL) == "" &&
		strings.TrimSpace(cfg.Auth.OAuth.Issuer) == "" &&
		strings.TrimSpace(cfg.Auth.CloudflareAccess.TeamDomain) == "" &&
		len(cfg.Auth.OAuth.Builtin.Clients) == 0 {
		cfg.Auth.LocalDevBypass = true
	}
	if cfg.Sideload.Subagent.Enabled &&
		strings.TrimSpace(cfg.Sideload.Subagent.DockerImage) == "" &&
		strings.TrimSpace(cfg.Sideload.Subagent.Runtime) != "direct" {
		cfg.Sideload.Subagent.DockerImage = "pi:test"
	}
	if strings.TrimSpace(cfg.Preview.RedisURL) != "" &&
		strings.TrimSpace(cfg.Preview.PublicURL) == "" &&
		strings.TrimSpace(cfg.Auth.OAuth.PublicURL) == "" &&
		strings.TrimSpace(cfg.Auth.PublicOrigin) == "" {
		cfg.Preview.PublicURL = "https://preview.example.com"
	}
	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("wireTestPlan: config.Resolve: %v", err)
	}
	authz, err := security.NewAuthorizerFromPlan(plan)
	if err != nil {
		t.Fatalf("wireTestPlan: NewAuthorizerFromPlan: %v", err)
	}
	deps.Plan = plan
	deps.Authorizer = authz
	return deps
}

func mustNewTestServer(t *testing.T, deps Dependencies) (*sdkmcp.Server, error) {
	t.Helper()
	return NewServer(wireTestPlan(t, deps))
}

func mustNewTestHTTPHandler(t *testing.T, deps Dependencies) (http.Handler, error) {
	t.Helper()
	return NewHTTPHandler(wireTestPlan(t, deps))
}

func TestResolveAuthorizer_FailClosedAndFingerprint(t *testing.T) {
	// 1. All-nil Dependencies must fail closed (never fall back to LocalDevBypass).
	if _, err := resolveAuthorizer(Dependencies{}); err == nil {
		t.Fatal("expected resolveAuthorizer(empty) to fail closed")
	}

	cfgA := config.Default()
	cfgA.Auth.LocalDevBypass = true
	cfgA.Workspace.Root = t.TempDir()
	planA, err := config.Resolve(cfgA)
	if err != nil {
		t.Fatalf("Resolve(cfgA): %v", err)
	}
	authzA, err := security.NewAuthorizerFromPlan(planA)
	if err != nil {
		t.Fatalf("NewAuthorizerFromPlan(planA): %v", err)
	}

	// 2. Plan without Authorizer or Authorizer without Plan must fail closed.
	if _, err := resolveAuthorizer(Dependencies{Plan: planA}); err == nil {
		t.Fatal("expected resolveAuthorizer(Plan only) to fail closed")
	}
	if _, err := resolveAuthorizer(Dependencies{Authorizer: authzA}); err == nil {
		t.Fatal("expected resolveAuthorizer(Authorizer only) to fail closed")
	}
	if _, err := resolveAuthorizer(Dependencies{Config: cfgA}); err == nil {
		t.Fatal("expected resolveAuthorizer(Config only) to fail closed")
	}

	// 3. Mismatched fingerprint between Plan and Authorizer must fail closed.
	cfgB := config.Default()
	cfgB.Auth.LocalDevBypass = true
	cfgB.Workspace.Root = t.TempDir()
	planB, err := config.Resolve(cfgB)
	if err != nil {
		t.Fatalf("Resolve(cfgB): %v", err)
	}
	if _, err := resolveAuthorizer(Dependencies{Plan: planB, Authorizer: authzA}); err == nil {
		t.Fatal("expected resolveAuthorizer with mismatched fingerprint to fail closed")
	}

	// 4. Matching Plan + Authorizer succeeds.
	got, err := resolveAuthorizer(Dependencies{Plan: planA, Authorizer: authzA})
	if err != nil || got != authzA {
		t.Fatalf("expected matching Plan+Authorizer to succeed, got=%v err=%v", got, err)
	}
}

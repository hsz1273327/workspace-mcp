package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestReviewHTTPHandler_HashedConstantTimeTokenRejectsDifferentLengths(t *testing.T) {
	const tokenEnv = "TEST_R11_REVIEW_TOKEN"
	t.Setenv(tokenEnv, "very-secret-review-bearer-token-32bytes")

	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	cfg := &config.Config{
		Sideload: config.SideloadConfig{
			Subagent: config.SubagentConfig{
				Enabled: true,
				Runtime: "direct",
				ReviewHTTP: config.SubagentReviewHTTPConfig{
					Enabled:         true,
					BearerTokenEnv:  tokenEnv,
					MaxConcurrent:   2,
					RateLimitPerMin: 60,
				},
			},
		},
	}
	eng, err := subagent.NewEngine(cfg.Sideload.Subagent, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 65536, nil)
	mgr := task.NewManager(guard, router, output, task.Limits{})
	wsSvc := workspace.NewService(guard)

	h, err := NewReviewHTTPHandler(Dependencies{
		Config:    cfg,
		Subagent:  eng,
		Workspace: wsSvc,
		Tasks:     mgr,
	})
	if err != nil {
		t.Fatalf("NewReviewHTTPHandler: %v", err)
	}

	for _, badToken := range []string{"short", "very-secret-review-bearer-token-32bytes-extra", "wrong-token"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+badToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for bad token %q, got %d", badToken, rec.Code)
		}
	}

	// Valid token passes auth and reaches JSON validation (400 on missing required fields).
	req := httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer very-secret-review-bearer-token-32bytes")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		t.Fatalf("expected valid token to pass auth, got 401")
	}
}

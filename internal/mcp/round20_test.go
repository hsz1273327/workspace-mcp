package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type round20StubBearer struct {
	token string
}

func (s *round20StubBearer) VerifyToken(_ context.Context, token string) error {
	if token == s.token {
		return nil
	}
	return http.ErrNoCookie
}

func (s *round20StubBearer) ResourceMetadataURL() string {
	return "https://mcp.example.com/.well-known/oauth-protected-resource"
}

func (s *round20StubBearer) Middleware(next http.Handler) http.Handler {
	return next
}

func TestTasksUIKill_BothModeInvalidCFCookieWithValidBearerPassesCSRF(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Server.TasksUIEnabled = true
	deps.Config.Server.TasksPath = "/tasks"
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "both"
	deps.Config.Auth.CloudflareAccess.TeamDomain = "https://example.cloudflareaccess.com"
	deps.Config.Auth.CloudflareAccess.Audience = "aud-test"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:      "external",
		Issuer:        "https://idp.example.com",
		Audience:      "mcp-aud",
		PublicURL:     "https://mcp.example.com",
		AllowedEmails: []string{"owner@example.com"},
	}

	cf, err := security.NewCFJWTVerifier(security.AuthOptions{
		TeamDomain: "example.cloudflareaccess.com",
		Audience:   "aud-test",
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	multi, err := security.NewMultiAuthVerifier(cf, &round20StubBearer{token: "valid-bearer-tok"})
	if err != nil {
		t.Fatalf("NewMultiAuthVerifier: %v", err)
	}
	deps.Auth = multi
	deps.OAuthServer = nil

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/tasks/api/bg-missing/kill", nil)
	req.Host = "mcp.example.com"
	req.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "stale.invalid.cookie"})
	req.Header.Set("Authorization", "Bearer valid-bearer-tok")
	// Deliberately omit X-Requested-With: valid Bearer auth must not be blocked by CSRF check.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 (CSRF bypassed for valid Bearer despite stale CF_Authorization cookie), got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRegisterReviewCodeTool_HoldsRepoWriteActivityUntilBackgroundReviewCompletes(t *testing.T) {
	deps := newTestDeps(t, true)
	_, repoRoot, err := deps.Workspace.ResolveRepoRoot("github.com/org/sample")
	if err != nil {
		t.Fatalf("ResolveRepoRoot: %v", err)
	}
	gitInit := exec.Command("git", "init", repoRoot)
	if out, err := gitInit.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}

	// Create a fake pi binary that sleeps briefly so the background review stays active.
	binDir := t.TempDir()
	fakePi := filepath.Join(binDir, "pi")
	if err := os.WriteFile(fakePi, []byte("#!/bin/sh\nsleep 0.35\necho 'Verdict: APPROVE'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	subCfg := deps.Config.Sideload.Subagent
	subCfg.Enabled = true
	subCfg.Runtime = "direct"
	subCfg.Binary = fakePi
	subCfg.DefaultTimeout = config.Duration{Duration: 15 * time.Second}
	subCfg.MaxTimeout = config.Duration{Duration: 30 * time.Second}
	deps.Config.Sideload.Subagent = subCfg
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	eng, err := subagent.NewEngine(subCfg, t.TempDir(), outProc)
	if err != nil {
		t.Fatalf("subagent.NewEngine: %v", err)
	}
	deps.Subagent = eng

	srv, err := mustNewTestServer(t, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("srv.Connect: %v", err)
	}
	defer func() { _ = ss.Close() }()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "review_code",
		Arguments: map[string]any{
			"work_dir": "github.com/org/sample",
			"mode":     "full",
		},
	})
	if err != nil {
		t.Fatalf("CallTool(review_code): %v", err)
	}
	if res.IsError {
		t.Fatalf("review_code returned error: %+v", res.Content)
	}
	var payload struct {
		TaskID string `json:"task_id"`
	}
	tc, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", res.Content[0])
	}
	if err := json.Unmarshal([]byte(tc.Text), &payload); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if payload.TaskID == "" {
		t.Fatal("expected non-empty task_id")
	}

	// While the background review is still running, BeginScopedDispatch must be blocked.
	if release, lockErr := deps.Tasks.BeginScopedDispatch(repoRoot); lockErr == nil {
		release()
		t.Fatal("expected BeginScopedDispatch to fail while background review_code holds repo write-activity lock")
	}

	// Wait for the background review to finish.
	poll, err := deps.Tasks.WaitBG(ctx, payload.TaskID, 0, 16384, 15*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if poll.Task.Status != "completed" {
		t.Fatalf("expected completed review status, got %q (output=%q)", poll.Task.Status, poll.Output)
	}

	// Once WaitBG returns, OnComplete has already released the coordination lock.
	release, lockErr := deps.Tasks.BeginScopedDispatch(repoRoot)
	if lockErr != nil {
		t.Fatalf("expected BeginScopedDispatch to succeed after background review completed, got: %v", lockErr)
	}
	release()
}

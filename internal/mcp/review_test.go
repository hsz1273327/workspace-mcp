package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func initTestReviewRepo(t *testing.T, wsRoot, project string) string {
	t.Helper()
	repoRoot := filepath.Join(wsRoot, filepath.FromSlash(project))
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	runGit("add", "main.go")
	runGit("commit", "-m", "init")
	runGit("checkout", "-b", "feature/review-me")
	if err := os.WriteFile(filepath.Join(repoRoot, "main.go"), []byte("package main\nfunc main() { println(\"hi\") }\n"), 0o644); err != nil {
		t.Fatalf("write main.go v2: %v", err)
	}
	runGit("add", "main.go")
	runGit("commit", "-m", "feat")
	runGit("checkout", "master")
	return repoRoot
}

func setupReviewTestDeps(t *testing.T, reviewHTTP bool) (Dependencies, string) {
	t.Helper()
	wsRoot := t.TempDir()
	initTestReviewRepo(t, wsRoot, "github.com/acme/demo")

	mockPi := filepath.Join(wsRoot, "mock-pi.sh")
	script := `#!/bin/sh
set -eu
cat >/dev/null
printf '{"type":"tool_execution_start","toolName":"read"}\n'
printf '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"**Verdict**: APPROVE\\n**Findings**: None"}],"stopReason":"stop"}}\n'
`
	if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock pi: %v", err)
	}

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = wsRoot
	cfg.Workspace.AllowedProjects = []string{"github.com/acme/demo"}
	cfg.Subagent.Enabled = true
	cfg.Subagent.Runtime = "direct"
	cfg.Subagent.Binary = mockPi
	cfg.Subagent.ReviewEnabled = true
	cfg.Subagent.DefaultTimeout = config.Duration{Duration: 15 * time.Second}
	cfg.Subagent.MaxTimeout = config.Duration{Duration: 30 * time.Second}
	if reviewHTTP {
		t.Setenv("TEST_REVIEW_HTTP_TOKEN_85", "ci-secret-token-85")
		cfg.Subagent.ReviewHTTP.Enabled = true
		cfg.Subagent.ReviewHTTP.Path = "/v1/review"
		cfg.Subagent.ReviewHTTP.BearerTokenEnv = "TEST_REVIEW_HTTP_TOKEN_85"
	}

	guard, err := security.NewPathGuard(wsRoot, cfg.Workspace.AllowedProjects)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
	wsSvc := workspace.NewService(guard)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	taskMgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 10,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	t.Cleanup(taskMgr.Shutdown)

	subEng, err := subagent.NewEngine(cfg.Subagent, wsRoot, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	deps := Dependencies{
		Version:   "test",
		Config:    cfg,
		Auth:      func() security.HTTPMiddleware { v, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true}); if err != nil { t.Fatalf("NewBearerVerifier: %v", err) }; return v }(),
		Workspace: wsSvc,
		Tasks:     taskMgr,
		Subagent:  subEng,
	}
	return deps, wsRoot
}

func TestReviewCodeMCPToolRBACAndBackground(t *testing.T) {
	deps, _ := setupReviewTestDeps(t, false)
	authz, err := security.NewClientAuthorizer(map[string]security.ClientPolicy{
		"dev-no-review": {Role: security.RoleDeveloper},
		"rev-allowed":   {Role: security.RoleReviewer, AllowSubagentReview: true, AllowedProjects: []string{"github.com/acme/demo"}},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer: %v", err)
	}
	deps.Authorizer = authz

	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Reviewer with allow_subagent_review=true can list and call review_code (sync & background).
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctxRev := security.WithOAuthClientID(context.Background(), "rev-allowed")
	srvSess, err := srv.Connect(ctxRev, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = srvSess.Close() }()

	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-rev", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctxRev, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cliSess.Close() }()

	toolsRes, err := cliSess.ListTools(ctxRev, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	foundReview := false
	for _, tool := range toolsRes.Tools {
		if tool.Name == security.ToolReviewCode {
			foundReview = true
		}
	}
	if !foundReview {
		t.Fatalf("expected review_code visible to reviewer with allow_subagent_review=true")
	}

	// Sync call
	callRes, err := cliSess.CallTool(ctxRev, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"project":  "github.com/acme/demo",
			"base_ref": "master",
			"head_ref": "feature/review-me",
		},
	})
	if err != nil {
		t.Fatalf("CallTool(review_code sync): %v", err)
	}
	txt := callRes.Content[0].(*sdkmcp.TextContent).Text
	var revOut subagent.ReviewResult
	if err := json.Unmarshal([]byte(txt), &revOut); err != nil {
		t.Fatalf("unmarshal sync result: %v (%s)", err, txt)
	}
	if revOut.ExitCode != 0 || !revOut.Isolated || !strings.Contains(revOut.FinalText, "APPROVE") {
		t.Fatalf("unexpected sync review output: %+v", revOut)
	}

	// Background call + wait_bg
	bgRes, err := cliSess.CallTool(ctxRev, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"project":    "github.com/acme/demo",
			"base_ref":   "master",
			"head_ref":   "feature/review-me",
			"background": true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool(review_code background): %v", err)
	}
	var bgPayload map[string]any
	if err := json.Unmarshal([]byte(bgRes.Content[0].(*sdkmcp.TextContent).Text), &bgPayload); err != nil {
		t.Fatalf("unmarshal bg payload: %v", err)
	}
	taskID, _ := bgPayload["task_id"].(string)
	if !strings.HasPrefix(taskID, "rev-") {
		t.Fatalf("expected rev- task_id, got %+v", bgPayload)
	}

	waitRes, err := deps.Tasks.WaitBG(context.Background(), taskID, 0, 32768, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if waitRes.Task.Status != task.BGStatusCompleted || !strings.Contains(waitRes.Output, "APPROVE") {
		t.Fatalf("unexpected background review outcome: %+v", waitRes)
	}

	// Developer WITHOUT allow_subagent_review=true must NOT see or call review_code.
	t3, t4 := sdkmcp.NewInMemoryTransports()
	ctxDev := security.WithOAuthClientID(context.Background(), "dev-no-review")
	srvSess2, err := srv.Connect(ctxDev, t3, nil)
	if err != nil {
		t.Fatalf("server connect dev: %v", err)
	}
	defer func() { _ = srvSess2.Close() }()
	cli2 := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-dev", Version: "1.0"}, nil)
	cliSess2, err := cli2.Connect(ctxDev, t4, nil)
	if err != nil {
		t.Fatalf("client connect dev: %v", err)
	}
	defer func() { _ = cliSess2.Close() }()

	devTools, err := cliSess2.ListTools(ctxDev, nil)
	if err != nil {
		t.Fatalf("dev ListTools: %v", err)
	}
	for _, tool := range devTools.Tools {
		if tool.Name == security.ToolReviewCode {
			t.Fatalf("developer without allow_subagent_review must not see review_code")
		}
	}
	if _, err := cliSess2.CallTool(ctxDev, &sdkmcp.CallToolParams{
		Name:      security.ToolReviewCode,
		Arguments: map[string]any{"project": "github.com/acme/demo"},
	}); err == nil {
		t.Fatalf("expected access denied for developer without allow_subagent_review")
	}
}

func TestReviewHTTPEndpointAuthValidationAndExecution(t *testing.T) {
	// 1. Disabled by default -> 404
	depsOff, _ := setupReviewTestDeps(t, false)
	hOff, err := NewHTTPHandler(depsOff)
	if err != nil {
		t.Fatalf("NewHTTPHandler(off): %v", err)
	}
	rec := httptest.NewRecorder()
	hOff.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when review_http disabled, got %d", rec.Code)
	}

	// 2. Enabled -> auth, method, project allowlist, and happy path
	deps, _ := setupReviewTestDeps(t, true)
	h, err := NewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler(on): %v", err)
	}

	// Wrong method -> 405
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/review", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", rec.Code)
	}

	// Missing Bearer -> 401
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{"project":"github.com/acme/demo"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Wrong Bearer -> 401
	reqBadTok := httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{"project":"github.com/acme/demo"}`))
	reqBadTok.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadTok)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// Disallowed project -> 403
	reqForbidden := httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{"project":"github.com/evil/other","fetch":false}`))
	reqForbidden.Header.Set("Authorization", "Bearer ci-secret-token-85")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqForbidden)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed project, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Valid request -> 200 with structured ReviewResult
	body := bytes.NewBufferString(`{"project":"github.com/acme/demo","base_ref":"master","head_ref":"feature/review-me","fetch":false,"focus":"security"}`)
	reqOK := httptest.NewRequest(http.MethodPost, "/v1/review", body)
	reqOK.Header.Set("Authorization", "Bearer ci-secret-token-85")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid review request, got %d (%s)", rec.Code, rec.Body.String())
	}
	var res subagent.ReviewResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if res.Mode != subagent.ReviewModeDiff || res.ExitCode != 0 || !res.Isolated || !strings.Contains(res.FinalText, "APPROVE") {
		t.Fatalf("unexpected HTTP review response: %+v", res)
	}

	// Full-repository audit mode via HTTP -> 200 with mode="full"
	reqFull := httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{"mode":"full","project":"github.com/acme/demo","fetch":false,"focus":"architecture"}`))
	reqFull.Header.Set("Authorization", "Bearer ci-secret-token-85")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqFull)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for full review request, got %d (%s)", rec.Code, rec.Body.String())
	}
	var fullRes subagent.ReviewResult
	if err := json.Unmarshal(rec.Body.Bytes(), &fullRes); err != nil {
		t.Fatalf("unmarshal full response: %v", err)
	}
	if fullRes.Mode != subagent.ReviewModeFull || fullRes.ExitCode != 0 {
		t.Fatalf("unexpected HTTP full review response: %+v", fullRes)
	}

	// Invalid mode -> 400
	reqBadMode := httptest.NewRequest(http.MethodPost, "/v1/review", strings.NewReader(`{"mode":"invalid","project":"github.com/acme/demo","fetch":false}`))
	reqBadMode.Header.Set("Authorization", "Bearer ci-secret-token-85")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadMode)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", rec.Code)
	}
}

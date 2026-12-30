package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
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
	cfg.Workspace.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/acme/demo"})
	cfg.Sideload.Subagent.Enabled = true
	cfg.Sideload.Subagent.Runtime = "direct"
	cfg.Sideload.Subagent.Binary = mockPi
	cfg.Sideload.Subagent.ReviewEnabled = true
	cfg.Sideload.Subagent.DefaultTimeout = config.Duration{Duration: 15 * time.Second}
	cfg.Sideload.Subagent.MaxTimeout = config.Duration{Duration: 30 * time.Second}
	if reviewHTTP {
		t.Setenv("TEST_REVIEW_HTTP_TOKEN_85", "ci-secret-token-85")
		cfg.Sideload.Subagent.ReviewHTTP.Enabled = true
		cfg.Sideload.Subagent.ReviewHTTP.Path = "/v1/review"
		cfg.Sideload.Subagent.ReviewHTTP.BearerTokenEnv = "TEST_REVIEW_HTTP_TOKEN_85"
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

	subEng, err := subagent.NewEngine(cfg.Sideload.Subagent, wsRoot, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	deps := Dependencies{
		Version: "test",
		Config:  cfg,
		Auth: func() security.HTTPMiddleware {
			v, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
			if err != nil {
				t.Fatalf("NewBearerVerifier: %v", err)
			}
			return v
		}(),
		Workspace: wsSvc,
		Tasks:     taskMgr,
		Subagent:  subEng,
	}
	return deps, wsRoot
}

func TestReviewCodeMCPToolRBACAndBackground(t *testing.T) {
	deps, _ := setupReviewTestDeps(t, false)
	authz := newTestAuthorizer(t, deps.Config, map[string]testClientPolicy{
		"dev-no-review": {Role: security.RoleDeveloper},
		"rev-allowed":   {Role: security.RoleReviewer, AllowSubagentReview: true, AllowedProjects: []string{"github.com/acme/demo"}},
	})
	deps.Authorizer = authz

	srv, err := mustNewTestServer(t, deps)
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

	// Pure-async MCP call + wait_bg (no blocking in MCP session)
	bgRes, err := cliSess.CallTool(ctxRev, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"project":  "github.com/acme/demo",
			"base_ref": "master",
			"head_ref": "feature/review-me",
			"title":    "PR #89 diff review",
		},
	})
	if err != nil {
		t.Fatalf("CallTool(review_code async): %v", err)
	}
	var bgPayload map[string]any
	if err := json.Unmarshal([]byte(bgRes.Content[0].(*sdkmcp.TextContent).Text), &bgPayload); err != nil {
		t.Fatalf("unmarshal async payload: %v", err)
	}
	taskID, _ := bgPayload["task_id"].(string)
	if !strings.HasPrefix(taskID, "rev-") {
		t.Fatalf("expected rev- task_id, got %+v", bgPayload)
	}
	if bgPayload["isolated"] != true || bgPayload["title"] != "PR #89 diff review" {
		t.Fatalf("unexpected async review payload: %+v", bgPayload)
	}

	waitRes, err := deps.Tasks.WaitBG(context.Background(), taskID, 0, 32768, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if waitRes.Task.Status != task.BGStatusCompleted || !strings.Contains(waitRes.Output, "=== SUBAGENT SUMMARY ===") || !strings.Contains(waitRes.Output, "APPROVE") {
		t.Fatalf("unexpected async review outcome: %+v", waitRes)
	}

	// Arch mode with valid exclusion filters via MCP -> succeeds with mode="arch"
	archRes, err := cliSess.CallTool(ctxRev, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"mode":               "arch",
			"project":            "github.com/acme/demo",
			"base_ref":           "master",
			"head_ref":           "feature/review-me",
			"exclude_paths":      []string{"docs/"},
			"exclude_categories": []string{"style"},
			"min_severity":       "medium",
		},
	})
	if err != nil {
		t.Fatalf("CallTool(review_code arch): %v", err)
	}
	var archPayload map[string]any
	if err := json.Unmarshal([]byte(archRes.Content[0].(*sdkmcp.TextContent).Text), &archPayload); err != nil {
		t.Fatalf("unmarshal arch payload: %v", err)
	}
	if archPayload["mode"] != string(subagent.ReviewModeArch) {
		t.Fatalf("expected arch mode payload, got %+v", archPayload)
	}
	archTaskID, _ := archPayload["task_id"].(string)
	if !strings.HasPrefix(archTaskID, "rev-") {
		t.Fatalf("expected rev- task_id for arch review, got %+v", archPayload)
	}
	archWaitRes, err := deps.Tasks.WaitBG(context.Background(), archTaskID, 0, 32768, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(arch): %v", err)
	}
	if archWaitRes.Task.Status != task.BGStatusCompleted || !strings.Contains(archWaitRes.Output, "APPROVE") {
		t.Fatalf("unexpected arch review outcome: %+v", archWaitRes)
	}

	// Invalid exclude_paths via MCP -> rejected with exclude_paths validation error
	badFilterRes, badFilterErr := cliSess.CallTool(ctxRev, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"mode":          "security",
			"project":       "github.com/acme/demo",
			"exclude_paths": []string{"../escape"},
		},
	})
	var badMsg string
	if badFilterErr != nil {
		badMsg = badFilterErr.Error()
	} else if badFilterRes != nil && badFilterRes.IsError && len(badFilterRes.Content) > 0 {
		if tc, ok := badFilterRes.Content[0].(*sdkmcp.TextContent); ok {
			badMsg = tc.Text
		}
	}
	if !strings.Contains(badMsg, "exclude_paths") {
		t.Fatalf("expected exclude_paths validation error via MCP, got err=%v res=%+v", badFilterErr, badFilterRes)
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
	hOff, err := mustNewTestHTTPHandler(t, depsOff)
	if err != nil {
		t.Fatalf("mustNewTestHTTPHandler(t, off): %v", err)
	}
	rec := httptest.NewRecorder()
	hOff.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when review_http disabled, got %d", rec.Code)
	}

	// 2. Enabled -> auth, method, project allowlist, and happy path
	deps, _ := setupReviewTestDeps(t, true)
	deps.Config.Sideload.Subagent.ReviewHTTP.RateLimitPerMin = 50
	h, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("mustNewTestHTTPHandler(t, on): %v", err)
	}

	// Wrong method -> 405
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/v1/review", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", rec.Code)
	}

	// Missing Bearer -> 401
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{"project":"github.com/acme/demo"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Wrong Bearer -> 401
	reqBadTok := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{"project":"github.com/acme/demo"}`))
	reqBadTok.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadTok)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// Disallowed project -> 403
	reqForbidden := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{"project":"github.com/evil/other","fetch":false}`))
	reqForbidden.Header.Set("Authorization", "Bearer ci-secret-token-85")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqForbidden)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed project, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Valid request -> 200 with structured ReviewResult
	body := bytes.NewBufferString(`{"project":"github.com/acme/demo","base_ref":"master","head_ref":"feature/review-me","fetch":false,"focus":"security"}`)
	reqOK := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", body)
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
	reqFull := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{"mode":"full","project":"github.com/acme/demo","fetch":false,"focus":"architecture"}`))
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

	// Security mode with valid filters via HTTP -> 200 with mode="security"
	reqSec := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{"mode":"security","project":"github.com/acme/demo","fetch":false,"exclude_paths":["docs/"],"exclude_categories":["style"],"min_severity":"medium"}`))
	reqSec.Header.Set("Authorization", "Bearer ci-secret-token-85")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqSec)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for security review request, got %d (%s)", rec.Code, rec.Body.String())
	}
	var secRes subagent.ReviewResult
	if err := json.Unmarshal(rec.Body.Bytes(), &secRes); err != nil {
		t.Fatalf("unmarshal security response: %v", err)
	}
	if secRes.Mode != subagent.ReviewModeSecurity || secRes.ExitCode != 0 {
		t.Fatalf("unexpected HTTP security review response: %+v", secRes)
	}

	// Invalid mode / filter values -> 400
	for _, badBody := range []string{
		`{"mode":"invalid","project":"github.com/acme/demo","fetch":false}`,
		`{"mode":"security","project":"github.com/acme/demo","fetch":false,"exclude_paths":["../secret"]}`,
		`{"mode":"security","project":"github.com/acme/demo","fetch":false,"exclude_categories":["bad cat"]}`,
		`{"mode":"arch","project":"github.com/acme/demo","fetch":false,"min_severity":"critical"}`,
	} {
		reqBad := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(badBody))
		reqBad.Header.Set("Authorization", "Bearer ci-secret-token-85")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, reqBad)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", badBody, rec.Code, rec.Body.String())
		}
	}
}

func TestReviewHTTPEndpointRateLimitAndConcurrencyCap(t *testing.T) {
	deps, _ := setupReviewTestDeps(t, true)
	deps.Config.Sideload.Subagent.ReviewHTTP.RateLimitPerMin = 2
	deps.Config.Sideload.Subagent.ReviewHTTP.MaxConcurrent = 1

	h, err := NewReviewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewReviewHTTPHandler: %v", err)
	}

	// 1. Per-IP rate limit: first 2 requests pass rate limiter (even if body is invalid JSON -> 400), 3rd returns 429.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{bad-json`))
		req.RemoteAddr = "198.51.100.10:12345"
		req.Header.Set("Authorization", "Bearer ci-secret-token-85")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d expected 400 (past rate limiter), got %d", i+1, rec.Code)
		}
	}

	reqRateLimited := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{}`))
	reqRateLimited.RemoteAddr = "198.51.100.10:12346"
	reqRateLimited.Header.Set("Authorization", "Bearer ci-secret-token-85")
	recRL := httptest.NewRecorder()
	h.ServeHTTP(recRL, reqRateLimited)
	if recRL.Code != http.StatusTooManyRequests || recRL.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d (Retry-After=%q)", recRL.Code, recRL.Header().Get("Retry-After"))
	}

	// Different IP is not affected by the first IP's rate limit.
	reqOtherIP := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{bad-json`))
	reqOtherIP.RemoteAddr = "198.51.100.20:12347"
	reqOtherIP.Header.Set("Authorization", "Bearer ci-secret-token-85")
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOtherIP)
	if recOther.Code != http.StatusBadRequest {
		t.Fatalf("expected second IP to pass rate limiter (400), got %d", recOther.Code)
	}
}

func TestReviewHTTPEndpointConcurrencyCapReturns503(t *testing.T) {
	deps, _ := setupReviewTestDeps(t, true)
	// Replace mock pi script with a slow script so the first request holds the single concurrency slot.
	slowPi := filepath.Join(t.TempDir(), "slow-pi.sh")
	script := "#!/bin/sh\nsleep 0.4\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"APPROVE\"}],\"stopReason\":\"stop\"}}\n'\n"
	if err := os.WriteFile(slowPi, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	deps.Config.Sideload.Subagent.Binary = slowPi
	deps.Config.Sideload.Subagent.ReviewHTTP.MaxConcurrent = 1
	deps.Config.Sideload.Subagent.ReviewHTTP.RateLimitPerMin = 10
	eng, err := subagent.NewEngine(deps.Config.Sideload.Subagent, deps.Config.Workspace.Root, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	deps.Subagent = eng

	h, err := NewReviewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewReviewHTTPHandler: %v", err)
	}

	slotAcquired := make(chan struct{})
	var once sync.Once
	reviewHTTPOnSlotAcquired = func() { once.Do(func() { close(slotAcquired) }) }
	t.Cleanup(func() { reviewHTTPOnSlotAcquired = nil })

	var wg sync.WaitGroup
	firstCode := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{"mode":"full","project":"github.com/acme/demo","fetch":false}`))
		req.RemoteAddr = "198.51.100.30:1111"
		req.Header.Set("Authorization", "Bearer ci-secret-token-85")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		firstCode = rec.Code
	}()

	//Why: Wait deterministically for the first request to acquire the concurrency
	// semaphore rather than sleeping a fixed duration so slow CI runners never flake.
	select {
	case <-slotAcquired:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first review request to acquire concurrency slot")
	}

	req2 := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{"mode":"full","project":"github.com/acme/demo","fetch":false}`))
	req2.RemoteAddr = "198.51.100.31:2222"
	req2.Header.Set("Authorization", "Bearer ci-secret-token-85")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	wg.Wait()

	if firstCode != http.StatusOK {
		t.Fatalf("expected first concurrent request to succeed (200), got %d", firstCode)
	}
	if rec2.Code != http.StatusServiceUnavailable || rec2.Header().Get("Retry-After") == "" {
		t.Fatalf("expected second concurrent request to return 503 with Retry-After, got %d (Retry-After=%q)", rec2.Code, rec2.Header().Get("Retry-After"))
	}
}

func TestReviewHTTPEndpointPreAuthRateLimitBlocksBruteForce(t *testing.T) {
	deps, _ := setupReviewTestDeps(t, true)
	deps.Config.Sideload.Subagent.ReviewHTTP.RateLimitPerMin = 2
	deps.Config.Sideload.Subagent.ReviewHTTP.MaxConcurrent = 1

	h, err := NewReviewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewReviewHTTPHandler: %v", err)
	}

	// First 2 unauthenticated/wrong-token probes return 401 and consume the per-IP quota.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{}`))
		req.RemoteAddr = "203.0.113.55:40000"
		req.Header.Set("Authorization", "Bearer wrong-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("probe %d expected 401, got %d", i+1, rec.Code)
		}
	}

	// 3rd unauthenticated probe from the same IP is throttled with 429 BEFORE auth check.
	req3 := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{}`))
	req3.RemoteAddr = "203.0.113.55:40001"
	req3.Header.Set("Authorization", "Bearer wrong-token")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests || rec3.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After on 3rd unauthenticated probe, got %d (Retry-After=%q)", rec3.Code, rec3.Header().Get("Retry-After"))
	}

	// A different IP is still unaffected and reaches auth check (401 on wrong token).
	reqOther := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", strings.NewReader(`{}`))
	reqOther.RemoteAddr = "203.0.113.56:40002"
	reqOther.Header.Set("Authorization", "Bearer wrong-token")
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusUnauthorized {
		t.Fatalf("expected unaffected IP to reach 401, got %d", recOther.Code)
	}
}

func TestReviewHTTPRateLimiterEvictsOldestWhenSaturated(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	rl := newReviewHTTPRateLimiter(10, reviewHTTPRateWindow)

	oldestIP := "198.51.100.1"
	for i := 0; i < maxReviewHTTPRateTrackedIPs; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		if i == 0 {
			ip = oldestIP
		}
		rl.entries[ip] = []time.Time{now.Add(time.Duration(i) * time.Millisecond)}
	}
	if len(rl.entries) != maxReviewHTTPRateTrackedIPs {
		t.Fatalf("expected saturated limiter map, got %d entries", len(rl.entries))
	}

	newIP := "203.0.113.250"
	if !rl.Allow(newIP, now.Add(500*time.Millisecond)) {
		t.Fatal("expected new legitimate IP to be allowed after evicting oldest bucket")
	}
	if _, exists := rl.entries[oldestIP]; exists {
		t.Fatalf("expected oldest bucket %q to be evicted", oldestIP)
	}
	if _, exists := rl.entries[newIP]; !exists {
		t.Fatalf("expected new IP %q to be admitted", newIP)
	}
	if len(rl.entries) > maxReviewHTTPRateTrackedIPs {
		t.Fatalf("expected limiter map to remain capped at %d, got %d", maxReviewHTTPRateTrackedIPs, len(rl.entries))
	}
}

func TestFormatBackgroundReviewLabel(t *testing.T) {
	cases := []struct {
		name  string
		prep  subagent.PreparedReview
		title string
		want  string
	}{
		{
			name: "full mode preserves head_ref and suppresses base_ref",
			prep: subagent.PreparedReview{Mode: subagent.ReviewModeFull, Project: "github.com/acme/demo", BaseRef: "master", HeadRef: "feature/x"},
			want: "review_code[full] (github.com/acme/demo head=feature/x)",
		},
		{
			name: "diff mode includes base and head range",
			prep: subagent.PreparedReview{Mode: subagent.ReviewModeDiff, Project: "github.com/acme/demo", BaseRef: "master", HeadRef: "feature/x"},
			want: "review_code[diff] (github.com/acme/demo master...feature/x)",
		},
		{
			name:  "explicit title takes precedence",
			prep:  subagent.PreparedReview{Mode: subagent.ReviewModeSecurity, Project: "github.com/acme/demo", HeadRef: "feature/x"},
			title: "PR #219 security check",
			want:  "review_code[security]: PR #219 security check (github.com/acme/demo)",
		},
	}
	for _, tc := range cases {
		if got := formatBackgroundReviewLabel(&tc.prep, tc.title); got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestReviewHTTPHandler_FailsClosedOnAbortedRuns(t *testing.T) {
	cases := []struct {
		name       string
		script     string
		timeoutSec int
		wantStatus int
	}{
		{
			name: "exit 0 with stopReason error returns 502",
			script: `#!/bin/sh
cat >/dev/null
printf '{"type":"message_end","message":{"role":"assistant","content":[],"stopReason":"error","errorMessage":"socket reset"}}\n'
exit 0
`,
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "non-zero exit without stopReason error returns 502",
			script: `#!/bin/sh
cat >/dev/null
echo "driver crashed" >&2
exit 2
`,
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "timed out run returns 504",
			script: `#!/bin/sh
cat >/dev/null
sleep 5
`,
			timeoutSec: 1,
			wantStatus: http.StatusGatewayTimeout,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps, _ := setupReviewTestDeps(t, true)
			mockPi := filepath.Join(t.TempDir(), "mock-pi-abort.sh")
			if err := os.WriteFile(mockPi, []byte(tc.script), 0o700); err != nil {
				t.Fatalf("write mock pi: %v", err)
			}
			deps.Config.Sideload.Subagent.Binary = mockPi
			outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
			eng, err := subagent.NewEngine(deps.Config.Sideload.Subagent, deps.Config.Workspace.Root, outProc)
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			deps.Subagent = eng

			h, err := NewReviewHTTPHandler(deps)
			if err != nil {
				t.Fatalf("NewReviewHTTPHandler: %v", err)
			}
			payload := map[string]any{
				"project":  "github.com/acme/demo",
				"mode":     "diff",
				"base_ref": "master",
				"head_ref": "feature/review-me",
			}
			if tc.timeoutSec > 0 {
				payload["timeout_sec"] = tc.timeoutSec
			}
			bodyBytes, _ := json.Marshal(payload)
			req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/review", bytes.NewReader(bodyBytes))
			req.Header.Set("Authorization", "Bearer ci-secret-token-85")
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("expected HTTP %d, got %d (body=%s)", tc.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestStartSerialShardedReview_OrchestrationAndCleanup(t *testing.T) {
	setupMultiModuleRepo := func(t *testing.T, script string) (Dependencies, string, *subagent.PreparedReview, subagent.ReviewPrepareOptions) {
		t.Helper()
		deps, _ := setupReviewTestDeps(t, false)
		repoRoot := filepath.Join(deps.Config.Workspace.Root, "github.com", "acme", "demo")
		write := func(rel, content string) {
			full := filepath.Join(repoRoot, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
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
		write("pkg/alpha/a.go", "package alpha\n")
		write("pkg/beta/b.go", "package beta\n")
		runGit("add", ".")
		runGit("commit", "-m", "add alpha and beta")

		mockPi := filepath.Join(t.TempDir(), "mock-pi-serial.sh")
		if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
			t.Fatalf("write mock pi: %v", err)
		}
		deps.Config.Sideload.Subagent.Binary = mockPi
		outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
		eng, err := subagent.NewEngine(deps.Config.Sideload.Subagent, deps.Config.Workspace.Root, outProc)
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		deps.Subagent = eng

		prepOpts := subagent.ReviewPrepareOptions{
			Mode:         string(subagent.ReviewModeDiff),
			Project:      "github.com/acme/demo",
			RepoRoot:     repoRoot,
			ExcludePaths: []string{"vendor/"},
		}
		base, err := deps.Subagent.PrepareReview(context.Background(), prepOpts)
		if err != nil {
			t.Fatalf("PrepareReview: %v", err)
		}
		return deps, repoRoot, base, prepOpts
	}

	t.Run("all_shards_approve_and_release", func(t *testing.T) {
		script := "#!/bin/sh\ncat >/dev/null\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"**Verdict**: `APPROVE`\"}],\"stopReason\":\"stop\"}}\\n'\n"
		deps, _, base, prepOpts := setupMultiModuleRepo(t, script)
		var released bool
		info, err := startSerialShardedReview(deps, base, prepOpts, func() { released = true }, "serial approve", "", "", 10*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 16384, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusCompleted || res.Task.ExitCode != 0 {
			t.Fatalf("expected completed/0, got %+v\noutput=%s", res.Task, res.Output)
		}
		if !released {
			t.Fatal("expected onRelease to be called after sharded review completion")
		}
		if !strings.Contains(res.Output, "**Verdict**: `APPROVE`") || !strings.Contains(res.Output, "Shard 1/") {
			t.Fatalf("expected aggregated APPROVE report, got:\n%s", res.Output)
		}
		if strings.Contains(res.Output, "=== SUBAGENT SUMMARY ===") {
			t.Fatalf("expected no duplicate SUBAGENT SUMMARY append for pre-formatted sharded report, got:\n%s", res.Output)
		}
	})

	t.Run("shard_failure_marks_incomplete_task_failed", func(t *testing.T) {
		script := "#!/bin/sh\ncat >/dev/null\necho 'boom' >&2\nexit 2\n"
		deps, _, base, prepOpts := setupMultiModuleRepo(t, script)
		var released bool
		info, err := startSerialShardedReview(deps, base, prepOpts, func() { released = true }, "serial fail", "", "", 10*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 16384, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusFailed || res.Task.ExitCode != 1 {
			t.Fatalf("expected failed/1 for INCOMPLETE sharded review, got %+v\noutput=%s", res.Task, res.Output)
		}
		if !released || !strings.Contains(res.Output, "INCOMPLETE") {
			t.Fatalf("expected released=true and INCOMPLETE report, released=%v output=%s", released, res.Output)
		}
	})

	t.Run("mixed_request_changes_and_failed_shard_still_fails_task", func(t *testing.T) {
		script := "#!/bin/sh\npayload=$(cat)\nif printf '%s' \"$payload\" | grep -q 'module=pkg/alpha'; then\n  printf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"**Verdict**: `REQUEST_CHANGES`\"}],\"stopReason\":\"stop\"}}\\n'\n  exit 0\nfi\necho 'boom' >&2\nexit 2\n"
		deps, _, base, prepOpts := setupMultiModuleRepo(t, script)
		var released bool
		info, err := startSerialShardedReview(deps, base, prepOpts, func() { released = true }, "serial mixed", "", "", 10*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 16384, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusFailed || res.Task.ExitCode != 1 {
			t.Fatalf("expected failed/1 when any shard failed even with REQUEST_CHANGES, got %+v\noutput=%s", res.Task, res.Output)
		}
		if !released || !strings.Contains(res.Output, "**Verdict**: `REQUEST_CHANGES`") {
			t.Fatalf("expected released=true and REQUEST_CHANGES verdict, released=%v output=%s", released, res.Output)
		}
	})

	t.Run("explicit_incomplete_verdict_exits_0_still_fails_task", func(t *testing.T) {
		script := "#!/bin/sh\npayload=$(cat)\nif printf '%s' \"$payload\" | grep -q 'module=pkg/alpha'; then\n  printf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"**Verdict**: `APPROVE`\"}],\"stopReason\":\"stop\"}}\\n'\nelse\n  printf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"**Verdict**: `INCOMPLETE` — cannot approve\"}],\"stopReason\":\"stop\"}}\\n'\nfi\n"
		deps, _, base, prepOpts := setupMultiModuleRepo(t, script)
		var released bool
		info, err := startSerialShardedReview(deps, base, prepOpts, func() { released = true }, "serial explicit incomplete", "", "", 10*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 16384, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusFailed || res.Task.ExitCode != 1 {
			t.Fatalf("expected failed/1 for explicit INCOMPLETE shard verdict, got %+v\noutput=%s", res.Task, res.Output)
		}
		if !released || !strings.Contains(res.Output, "**Verdict**: `INCOMPLETE`") {
			t.Fatalf("expected released=true and INCOMPLETE aggregated verdict, released=%v output=%s", released, res.Output)
		}
	})

	t.Run("per_shard_timeout_budget_allows_multi_shard_completion", func(t *testing.T) {
		script := "#!/bin/sh\ncat >/dev/null\nsleep 0.15\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"**Verdict**: `APPROVE`\"}],\"stopReason\":\"stop\"}}\\n'\n"
		deps, _, base, prepOpts := setupMultiModuleRepo(t, script)
		var released bool
		// Two shards sleeping 150ms each (~300ms total) exceed a single 250ms budget,
		// verifying timeout is applied per shard while the outer task deadline scales by len(shards).
		info, err := startSerialShardedReview(deps, base, prepOpts, func() { released = true }, "serial per-shard budget", "", "", 250*time.Millisecond)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 16384, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusCompleted || res.Task.ExitCode != 0 {
			t.Fatalf("expected completed/0 with per-shard timeout budget, got %+v\noutput=%s", res.Task, res.Output)
		}
		if !released || !strings.Contains(res.Output, "**Verdict**: `APPROVE`") {
			t.Fatalf("expected released=true and APPROVE report, released=%v output=%s", released, res.Output)
		}
	})
}

func TestReviewCodeMCPTool_SerialModulesEndToEnd(t *testing.T) {
	deps, wsRoot := setupReviewTestDeps(t, false)
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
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

	srv, err := mustNewTestServer(t, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctx := context.Background()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = srvSess.Close() }()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-serial", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cliSess.Close() }()

	// Single-module repo with serial_modules=true falls back to standard single background review.
	singleRes, err := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"project":        "github.com/acme/demo",
			"mode":           "full",
			"serial_modules": true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool(single-shard serial_modules): %v", err)
	}
	var singlePayload map[string]any
	if err := json.Unmarshal([]byte(singleRes.Content[0].(*sdkmcp.TextContent).Text), &singlePayload); err != nil {
		t.Fatalf("unmarshal single payload: %v", err)
	}
	if sm, _ := singlePayload["serial_modules"].(bool); !sm {
		t.Fatalf("expected serial_modules=true, got %+v", singlePayload)
	}
	singleTaskID, _ := singlePayload["task_id"].(string)
	waitSingle, err := deps.Tasks.WaitBG(ctx, singleTaskID, 0, 16384, 15*time.Second)
	if err != nil || waitSingle.Task.Status != task.BGStatusCompleted || strings.Contains(waitSingle.Output, "Shard 1/") {
		t.Fatalf("expected single-shard fallback to run single review without multi-shard report, err=%v res=%+v", err, waitSingle)
	}

	// Add two distinct modules so serial_modules=true fans out into >=2 shards.
	for rel, content := range map[string]string{
		"pkg/alpha/a.go": "package alpha\n",
		"pkg/beta/b.go":  "package beta\n",
	} {
		full := filepath.Join(repoRoot, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "add multi-module files")

	multiRes, err := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"project":        "github.com/acme/demo",
			"mode":           "full",
			"serial_modules": true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool(multi-shard serial_modules): %v", err)
	}
	var multiPayload map[string]any
	if err := json.Unmarshal([]byte(multiRes.Content[0].(*sdkmcp.TextContent).Text), &multiPayload); err != nil {
		t.Fatalf("unmarshal multi payload: %v", err)
	}
	if sm, _ := multiPayload["serial_modules"].(bool); !sm {
		t.Fatalf("expected serial_modules=true, got %+v", multiPayload)
	}

	multiTaskID, _ := multiPayload["task_id"].(string)
	waitRes, err := deps.Tasks.WaitBG(ctx, multiTaskID, 0, 16384, 15*time.Second)
	if err != nil || waitRes.Task.Status != task.BGStatusCompleted || waitRes.Task.ExitCode != 0 {
		t.Fatalf("multi-shard review failed: err=%v res=%+v", err, waitRes)
	}
	if !strings.Contains(waitRes.Output, "**Verdict**: `APPROVE`") || !strings.Contains(waitRes.Output, "Shard 1/") {
		t.Fatalf("expected aggregated APPROVE report, got:\n%s", waitRes.Output)
	}
}

func TestReviewCodeMCPTool_SerialModulesDiffIsolatedWorktreeAndExcludePaths(t *testing.T) {
	deps, wsRoot := setupReviewTestDeps(t, false)
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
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
	write := func(rel, content string) {
		full := filepath.Join(repoRoot, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	runGit("branch", "-M", "main")
	runGit("checkout", "-b", "feature/sharded-diff")
	write("pkg/alpha/a.go", "package alpha\nfunc A() int { return 1 }\n")
	write("pkg/beta/b.go", "package beta\nfunc B() int { return 2 }\n")
	write("vendor/skip/skip.go", "package skip\n")
	runGit("add", ".")
	runGit("commit", "-m", "add alpha beta and vendor")
	runGit("checkout", "main")

	srv, err := mustNewTestServer(t, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctx := context.Background()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = srvSess.Close() }()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-serial-diff", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cliSess.Close() }()

	res, err := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"project":        "github.com/acme/demo",
			"mode":           "diff",
			"base_ref":       "main",
			"head_ref":       "feature/sharded-diff",
			"exclude_paths":  []string{"vendor/"},
			"serial_modules": true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool(diff isolated serial_modules): %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if sm, _ := payload["serial_modules"].(bool); !sm {
		t.Fatalf("expected serial_modules=true, got %+v", payload)
	}
	if iso, _ := payload["isolated"].(bool); !iso {
		t.Fatalf("expected isolated=true when head_ref is set, got %+v", payload)
	}
	taskID, _ := payload["task_id"].(string)
	waitRes, err := deps.Tasks.WaitBG(ctx, taskID, 0, 16384, 15*time.Second)
	if err != nil || waitRes.Task.Status != task.BGStatusCompleted || waitRes.Task.ExitCode != 0 {
		t.Fatalf("isolated diff sharded review failed: err=%v res=%+v", err, waitRes)
	}
	if !strings.Contains(waitRes.Output, "pkg/alpha") || !strings.Contains(waitRes.Output, "pkg/beta") {
		t.Fatalf("expected pkg/alpha and pkg/beta shards in report, got:\n%s", waitRes.Output)
	}
	if strings.Contains(waitRes.Output, "vendor/skip") {
		t.Fatalf("expected vendor/ excluded from sharded diff report, got:\n%s", waitRes.Output)
	}
	// Verify isolated worktree was cleaned up on completion.
	if waitRes.Task.WorkDir != "" && waitRes.Task.WorkDir != repoRoot {
		if _, statErr := os.Stat(waitRes.Task.WorkDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected isolated review worktree %q to be removed after completion, statErr=%v", waitRes.Task.WorkDir, statErr)
		}
	}
}

func TestReviewCodeMCPTool_SerialModulesEdgeCases(t *testing.T) {
	t.Run("single_shard_incomplete_verdict_fails", func(t *testing.T) {
		deps, wsRoot := setupReviewTestDeps(t, false)
		mockPi := filepath.Join(wsRoot, "mock-pi.sh")
		script := `#!/bin/sh
set -eu
cat >/dev/null
printf '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"**Verdict**: INCOMPLETE\\npartial"}],"stopReason":"stop"}}\n'
`
		if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		base, err := deps.Subagent.PrepareReview(context.Background(), subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: filepath.Join(wsRoot, "github.com", "acme", "demo"), Mode: "full",
		})
		if err != nil {
			t.Fatalf("PrepareReview: %v", err)
		}
		info, err := startSerialShardedReview(deps, base, subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: base.RepoRoot, Mode: "full",
		}, nil, "single-incomplete", "", "", 10*time.Second)
		if err != nil {
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 8192, 10*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusFailed {
			t.Fatalf("expected single-shard INCOMPLETE verdict to fail, got status=%q output=%q", res.Task.Status, res.Output)
		}
	})

	t.Run("single_and_multi_shard_timeouts_report_timed_out", func(t *testing.T) {
		deps, wsRoot := setupReviewTestDeps(t, false)
		repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
		mockPi := filepath.Join(wsRoot, "mock-pi.sh")
		script := `#!/bin/sh
set -eu
cat >/dev/null
sleep 5
`
		if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		// Single-shard timeout
		base1, err := deps.Subagent.PrepareReview(context.Background(), subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full",
		})
		if err != nil {
			t.Fatalf("PrepareReview(1): %v", err)
		}
		info1, err := startSerialShardedReview(deps, base1, subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full",
		}, nil, "single-timeout", "", "", 250*time.Millisecond)
		if err != nil {
			t.Fatalf("startSerialShardedReview(1): %v", err)
		}
		res1, err := deps.Tasks.WaitBG(context.Background(), info1.ID, 0, 8192, 10*time.Second)
		if err != nil || res1.Task.Status != task.BGStatusTimedOut {
			t.Fatalf("expected single-shard BGStatusTimedOut, err=%v status=%q", err, res1.Task.Status)
		}

		// Add two modules for multi-shard timeout
		for rel, content := range map[string]string{
			"pkg/alpha/a.go": "package alpha\n",
			"pkg/beta/b.go":  "package beta\n",
		} {
			full := filepath.Join(repoRoot, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for _, args := range [][]string{{"add", "."}, {"commit", "-m", "two modules"}} {
			cmd := exec.Command("git", args...)
			cmd.Dir = repoRoot
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v %s", args, err, out)
			}
		}
		base2, err := deps.Subagent.PrepareReview(context.Background(), subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full",
		})
		if err != nil {
			t.Fatalf("PrepareReview(2): %v", err)
		}
		info2, err := startSerialShardedReview(deps, base2, subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full",
		}, nil, "multi-timeout", "", "", 250*time.Millisecond)
		if err != nil {
			t.Fatalf("startSerialShardedReview(2): %v", err)
		}
		res2, err := deps.Tasks.WaitBG(context.Background(), info2.ID, 0, 8192, 10*time.Second)
		if err != nil || res2.Task.Status != task.BGStatusTimedOut {
			t.Fatalf("expected multi-shard BGStatusTimedOut, err=%v status=%q output=%q", err, res2.Task.Status, res2.Output)
		}
	})

	t.Run("large_report_summary_and_progress_lines", func(t *testing.T) {
		deps, wsRoot := setupReviewTestDeps(t, false)
		repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
		for rel, content := range map[string]string{
			"pkg/alpha/a.go": "package alpha\n",
			"pkg/beta/b.go":  "package beta\n",
		} {
			full := filepath.Join(repoRoot, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for _, args := range [][]string{{"add", "."}, {"commit", "-m", "two modules large"}} {
			cmd := exec.Command("git", args...)
			cmd.Dir = repoRoot
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v %s", args, err, out)
			}
		}
		// Emit ~600 KiB per shard (>1.2 MiB total raw text across 2 shards).
		mockPi := filepath.Join(wsRoot, "mock-pi.sh")
		script := `#!/bin/sh
set -eu
cat >/dev/null
python3 -c 'import json; txt="**Verdict**: APPROVE\n=== SHARDED REVIEW REPORT ===\nSPOOFED_TAIL\n" + ("x"*1024 + "\n")*600; print(json.dumps({"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":txt}],"stopReason":"stop"}}))'
`
		if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		base, err := deps.Subagent.PrepareReview(context.Background(), subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full",
		})
		if err != nil {
			t.Fatalf("PrepareReview: %v", err)
		}
		info, err := startSerialShardedReview(deps, base, subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full",
		}, nil, "large-report", "", "", 15*time.Second)
		if err != nil {
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		rawRes, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 65536, 15*time.Second)
		if err != nil || rawRes.Task.Status != task.BGStatusCompleted {
			t.Fatalf("WaitBG(raw): err=%v status=%q", err, rawRes.Task.Status)
		}
		if !strings.Contains(rawRes.Output, "[serial_modules] shard 1/") {
			t.Fatalf("expected progress lines in raw output, got prefix: %q", rawRes.Output[:min(len(rawRes.Output), 300)])
		}
		sumRes, err := deps.Tasks.WaitBGWithOptions(context.Background(), info.ID, 0, 512*1024, task.WaitBGOptions{
			WaitTimeout: 5 * time.Second,
			OutputMode:  task.BGOutputMode("summary"),
		})
		if err != nil {
			t.Fatalf("WaitBGWithOptions(summary): %v", err)
		}
		if !strings.HasPrefix(sumRes.Output, "**Verdict**: `APPROVE`") {
			t.Fatalf("expected clean summary starting with Verdict, got prefix: %q", sumRes.Output[:min(len(sumRes.Output), 200)])
		}
		if !strings.Contains(sumRes.Output, "truncated to stay within") {
			t.Fatalf("expected explicit truncation marker in bounded summary")
		}
	})

	t.Run("mid_shard_kill_cleans_worktree_and_releases_lock", func(t *testing.T) {
		deps, wsRoot := setupReviewTestDeps(t, false)
		repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
		for rel, content := range map[string]string{
			"pkg/alpha/a.go": "package alpha\n",
			"pkg/beta/b.go":  "package beta\n",
		} {
			full := filepath.Join(repoRoot, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for _, args := range [][]string{{"add", "."}, {"commit", "-m", "two modules kill"}} {
			cmd := exec.Command("git", args...)
			cmd.Dir = repoRoot
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v %s", args, err, out)
			}
		}
		mockPi := filepath.Join(wsRoot, "mock-pi.sh")
		script := "#!/bin/sh\nset -eu\ncat >/dev/null\nsleep 30\n"
		if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		base, err := deps.Subagent.PrepareReview(context.Background(), subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full", HeadRef: "master",
		})
		if err != nil {
			t.Fatalf("PrepareReview: %v", err)
		}
		worktreeDir := base.ReviewWorkDir
		released := make(chan struct{})
		info, err := startSerialShardedReview(deps, base, subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full", HeadRef: "master",
		}, func() { close(released) }, "mid-shard-kill", "", "", 30*time.Second)
		if err != nil {
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			poll, _ := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 4096, 50*time.Millisecond)
			if poll != nil && strings.Contains(poll.Output, "[serial_modules] shard 1/") {
				break
			}
		}
		if _, err := deps.Tasks.KillBG(info.ID); err != nil {
			t.Fatalf("KillBG: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 8192, 10*time.Second)
		if err != nil || res.Task.Status != task.BGStatusKilled {
			t.Fatalf("expected BGStatusKilled after mid-shard KillBG, err=%v status=%q", err, res.Task.Status)
		}
		select {
		case <-released:
		case <-time.After(2 * time.Second):
			t.Fatal("expected onRelease callback to run after mid-shard KillBG")
		}
		if worktreeDir != repoRoot {
			if _, statErr := os.Stat(worktreeDir); !os.IsNotExist(statErr) {
				t.Fatalf("expected isolated worktree %q removed after KillBG, statErr=%v", worktreeDir, statErr)
			}
		}
	})

	t.Run("collect_target_files_failure_cleans_up", func(t *testing.T) {
		deps, wsRoot := setupReviewTestDeps(t, false)
		repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
		base, err := deps.Subagent.PrepareReview(context.Background(), subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "full", HeadRef: "master",
		})
		if err != nil {
			t.Fatalf("PrepareReview: %v", err)
		}
		worktreeDir := base.ReviewWorkDir
		released := make(chan struct{})
		base.Mode = "diff"
		base.BaseRef = "nonexistent-ref-for-collect-error"
		base.ResolvedBase = "nonexistent-ref-for-collect-error"
		info, err := startSerialShardedReview(deps, base, subagent.ReviewPrepareOptions{
			Project: "github.com/acme/demo", RepoRoot: repoRoot, Mode: "diff", BaseRef: base.BaseRef, HeadRef: "master",
		}, func() { close(released) }, "collect-fail", "", "", 10*time.Second)
		if err != nil {
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 8192, 10*time.Second)
		if err != nil || res.Task.Status != task.BGStatusFailed {
			t.Fatalf("expected BGStatusFailed on CollectReviewTargetFiles error, err=%v status=%q", err, res.Task.Status)
		}
		select {
		case <-released:
		case <-time.After(2 * time.Second):
			t.Fatal("expected onRelease callback to run on CollectReviewTargetFiles failure")
		}
		if worktreeDir != repoRoot {
			if _, statErr := os.Stat(worktreeDir); !os.IsNotExist(statErr) {
				t.Fatalf("expected isolated worktree %q removed after CollectReviewTargetFiles failure, statErr=%v", worktreeDir, statErr)
			}
		}
	})
}

func TestReviewCodeMCPTool_SerialModulesSecurityWithBaseRef(t *testing.T) {
	deps, wsRoot := setupReviewTestDeps(t, false)
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	for rel, content := range map[string]string{
		"pkg/auth/a.go":   "package auth\n",
		"pkg/crypto/c.go": "package crypto\n",
	} {
		full := filepath.Join(repoRoot, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("checkout", "-b", "feature/sec-sharded")
	runGit("add", ".")
	runGit("commit", "-m", "add auth and crypto")
	runGit("checkout", "master")

	srv, err := mustNewTestServer(t, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctx := context.Background()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = srvSess.Close() }()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-sec-serial", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cliSess.Close() }()

	res, err := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: security.ToolReviewCode,
		Arguments: map[string]any{
			"project":        "github.com/acme/demo",
			"mode":           "security",
			"base_ref":       "master",
			"head_ref":       "feature/sec-sharded",
			"serial_modules": true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool(security serial_modules): %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	taskID, _ := payload["task_id"].(string)
	waitRes, err := deps.Tasks.WaitBG(ctx, taskID, 0, 16384, 15*time.Second)
	if err != nil || waitRes.Task.Status != task.BGStatusCompleted {
		t.Fatalf("security serial_modules failed: err=%v status=%q output=%q", err, waitRes.Task.Status, waitRes.Output)
	}
	if !strings.Contains(waitRes.Output, "pkg/auth") || !strings.Contains(waitRes.Output, "pkg/crypto") {
		t.Fatalf("expected pkg/auth and pkg/crypto shards, got:\n%s", waitRes.Output)
	}
}

func TestReviewCodeArchWorkflowGuidanceOptInAndIsolation(t *testing.T) {
	deps, wsRoot := setupReviewTestDeps(t, false)
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	runGit := func(args ...string) {
		t.Helper()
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
	if err := os.MkdirAll(filepath.Join(repoRoot, "docs", "design"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit("checkout", "-b", "design/docs-only")
	if err := os.WriteFile(filepath.Join(repoRoot, "docs", "design", "spec.md"), []byte("# Architecture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "docs/design/spec.md")
	runGit("commit", "-m", "docs: add spec")
	runGit("branch", "review/milestone-close")
	runGit("checkout", "master")

	callReview := func(t *testing.T, cliSess *sdkmcp.ClientSession, args map[string]any) (map[string]any, task.BGTaskInfo, string) {
		t.Helper()
		ctx := context.Background()
		res, err := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      security.ToolReviewCode,
			Arguments: args,
		})
		if err != nil {
			t.Fatalf("CallTool(review_code): %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		taskID, _ := payload["task_id"].(string)
		waitRes, err := deps.Tasks.WaitBG(ctx, taskID, 0, 16384, 15*time.Second)
		if err != nil || waitRes.Task.Status != task.BGStatusCompleted {
			t.Fatalf("WaitBG(%s) failed: err=%v status=%q", taskID, err, waitRes.Task.Status)
		}
		return payload, waitRes.Task, waitRes.Output
	}

	connectClient := func(t *testing.T) (*sdkmcp.ServerSession, *sdkmcp.ClientSession) {
		t.Helper()
		srv, err := mustNewTestServer(t, deps)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t1, t2 := sdkmcp.NewInMemoryTransports()
		ctx := context.Background()
		srvSess, err := srv.Connect(ctx, t1, nil)
		if err != nil {
			t.Fatalf("server connect: %v", err)
		}
		cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-arch-guidance", Version: "1.0"}, nil)
		cliSess, err := cli.Connect(ctx, t2, nil)
		if err != nil {
			_ = srvSess.Close()
			t.Fatalf("client connect: %v", err)
		}
		return srvSess, cliSess
	}

	// 1. Default disabled (WorkflowGuidanceEnabled=false on task.Manager): mode="arch" omits workflow_guidance everywhere.
	srvSessOff, cliSessOff := connectClient(t)
	payloadOff, taskOff, _ := callReview(t, cliSessOff, map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "arch",
		"base_ref": "master",
		"head_ref": "design/docs-only",
	})
	_ = cliSessOff.Close()
	_ = srvSessOff.Close()
	if _, exists := payloadOff["workflow_guidance"]; exists || taskOff.WorkflowGuidance != "" {
		t.Fatalf("expected workflow_guidance omitted when disabled, payload=%+v task=%q", payloadOff, taskOff.WorkflowGuidance)
	}

	// 2. Enabled via task.Manager (single source of truth): mode="arch" emits general vs design/* guidance and keeps Output isolated.
	guard, err := security.NewPathGuard(wsRoot, deps.Config.Workspace.AllowedProjects)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	enabledMgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout:      10 * time.Second,
		MaxSyncTimeout:          30 * time.Second,
		MaxBGTasks:              4,
		MaxRetainedBGTasks:      10,
		DefaultBGTimeout:        30 * time.Second,
		MaxBGTimeout:            time.Minute,
		WorkflowGuidanceEnabled: true,
	})
	t.Cleanup(enabledMgr.Shutdown)
	deps.Tasks = enabledMgr

	srvSessOn, cliSessOn := connectClient(t)
	defer func() {
		_ = cliSessOn.Close()
		_ = srvSessOn.Close()
	}()

	payloadGeneral, taskGeneral, outGeneral := callReview(t, cliSessOn, map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "arch",
		"base_ref": "master",
		"head_ref": "feature/review-me",
	})
	if payloadGeneral["workflow_guidance"] != workflow.ArchReviewGuidanceGeneral || taskGeneral.WorkflowGuidance != workflow.ArchReviewGuidanceGeneral {
		t.Fatalf("expected general arch guidance, payload=%q task=%q", payloadGeneral["workflow_guidance"], taskGeneral.WorkflowGuidance)
	}
	if strings.Contains(outGeneral, workflow.ArchReviewGuidanceGeneral) {
		t.Fatalf("workflow_guidance must not pollute review Output:\n%s", outGeneral)
	}

	payloadDesign, taskDesign, outDesign := callReview(t, cliSessOn, map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "arch",
		"base_ref": "master",
		"head_ref": "design/docs-only",
	})
	if payloadDesign["workflow_guidance"] != workflow.ArchReviewGuidanceDesign || taskDesign.WorkflowGuidance != workflow.ArchReviewGuidanceDesign {
		t.Fatalf("expected design/* arch guidance, payload=%q task=%q", payloadDesign["workflow_guidance"], taskDesign.WorkflowGuidance)
	}
	if strings.Contains(outDesign, workflow.ArchReviewGuidanceDesign) {
		t.Fatalf("design/* workflow_guidance must not pollute review Output:\n%s", outDesign)
	}

	// 2b. Enabled with serial_modules=true on design/* propagates design arch guidance too.
	payloadSerial, taskSerial, _ := callReview(t, cliSessOn, map[string]any{
		"project":        "github.com/acme/demo",
		"mode":           "arch",
		"base_ref":       "master",
		"head_ref":       "design/docs-only",
		"serial_modules": true,
	})
	if payloadSerial["workflow_guidance"] != workflow.ArchReviewGuidanceDesign || taskSerial.WorkflowGuidance != workflow.ArchReviewGuidanceDesign {
		t.Fatalf("expected serial_modules design/* arch guidance, payload=%q task=%q", payloadSerial["workflow_guidance"], taskSerial.WorkflowGuidance)
	}

	// 2c. Enabled: mode="full" emits general guidance off review/* and closure guidance on review/*.
	payloadFullGeneral, taskFullGeneral, outFullGeneral := callReview(t, cliSessOn, map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "full",
		"head_ref": "feature/review-me",
	})
	if payloadFullGeneral["workflow_guidance"] != workflow.FullReviewGuidanceGeneral || taskFullGeneral.WorkflowGuidance != workflow.FullReviewGuidanceGeneral {
		t.Fatalf("expected general full guidance, payload=%q task=%q", payloadFullGeneral["workflow_guidance"], taskFullGeneral.WorkflowGuidance)
	}
	if strings.Contains(outFullGeneral, workflow.FullReviewGuidanceGeneral) {
		t.Fatalf("full workflow_guidance must not pollute review Output:\n%s", outFullGeneral)
	}

	payloadFullReview, taskFullReview, outFullReview := callReview(t, cliSessOn, map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "full",
		"head_ref": "review/milestone-close",
	})
	if payloadFullReview["workflow_guidance"] != workflow.FullReviewGuidanceClosure || taskFullReview.WorkflowGuidance != workflow.FullReviewGuidanceClosure {
		t.Fatalf("expected review/* full guidance, payload=%q task=%q", payloadFullReview["workflow_guidance"], taskFullReview.WorkflowGuidance)
	}
	if strings.Contains(outFullReview, workflow.FullReviewGuidanceClosure) {
		t.Fatalf("review/* full workflow_guidance must not pollute review Output:\n%s", outFullReview)
	}

	payloadFullSerial, taskFullSerial, _ := callReview(t, cliSessOn, map[string]any{
		"project":        "github.com/acme/demo",
		"mode":           "full",
		"head_ref":       "review/milestone-close",
		"serial_modules": true,
	})
	if payloadFullSerial["workflow_guidance"] != workflow.FullReviewGuidanceClosure || taskFullSerial.WorkflowGuidance != workflow.FullReviewGuidanceClosure {
		t.Fatalf("expected serial_modules review/* full guidance, payload=%q task=%q", payloadFullSerial["workflow_guidance"], taskFullSerial.WorkflowGuidance)
	}

	// 3. Enabled: non-arch/non-full mode ("diff") must NOT emit workflow_guidance.
	payloadDiff, taskDiff, _ := callReview(t, cliSessOn, map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "diff",
		"base_ref": "master",
		"head_ref": "feature/review-me",
	})
	if _, exists := payloadDiff["workflow_guidance"]; exists || taskDiff.WorkflowGuidance != "" {
		t.Fatalf("expected diff mode to omit workflow_guidance, payload=%+v task=%q", payloadDiff, taskDiff.WorkflowGuidance)
	}
}

func TestReviewCodeLessonReminderCadence(t *testing.T) {
	deps, wsRoot := setupReviewTestDeps(t, false)
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	runGit := func(args ...string) {
		t.Helper()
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
	runGit("checkout", "-b", "design/docs-only")
	if err := os.WriteFile(filepath.Join(repoRoot, "README.md"), []byte("# Demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "docs: add readme")
	runGit("checkout", "master")

	guard, err := security.NewPathGuard(wsRoot, deps.Config.Workspace.AllowedProjects)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout:           10 * time.Second,
		MaxSyncTimeout:               30 * time.Second,
		MaxBGTasks:                   4,
		MaxRetainedBGTasks:           20,
		DefaultBGTimeout:             30 * time.Second,
		MaxBGTimeout:                 time.Minute,
		WorkflowGuidanceEnabled:      true,
		ReviewLessonReminderInterval: 4,
	})
	t.Cleanup(mgr.Shutdown)
	deps.Tasks = mgr

	srv, err := mustNewTestServer(t, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctx := context.Background()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-lesson-reminder", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctx, t2, nil)
	if err != nil {
		_ = srvSess.Close()
		t.Fatalf("client connect: %v", err)
	}
	defer func() {
		_ = cliSess.Close()
		_ = srvSess.Close()
	}()

	callReview := func(args map[string]any) (map[string]any, task.BGTaskInfo, string) {
		t.Helper()
		res, err := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      security.ToolReviewCode,
			Arguments: args,
		})
		if err != nil {
			t.Fatalf("CallTool(review_code): %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		taskID, _ := payload["task_id"].(string)
		waitRes, err := deps.Tasks.WaitBG(ctx, taskID, 0, 16384, 15*time.Second)
		if err != nil || waitRes.Task.Status != task.BGStatusCompleted {
			t.Fatalf("WaitBG(%s) failed: err=%v status=%q", taskID, err, waitRes.Task.Status)
		}
		return payload, waitRes.Task, waitRes.Output
	}

	// Non-counting modes (arch, security) never advance the diff/full counter.
	for _, mode := range []string{"arch", "security"} {
		_, info, _ := callReview(map[string]any{
			"project":  "github.com/acme/demo",
			"mode":     mode,
			"base_ref": "master",
			"head_ref": "feature/review-me",
		})
		if strings.Contains(info.WorkflowGuidance, workflow.ReviewLessonReminderGuidance) {
			t.Fatalf("mode=%s must not emit lesson reminder: %q", mode, info.WorkflowGuidance)
		}
	}

	// Rounds 1-3 (diff, including serial_modules=true counted as 1) omit reminder.
	for round := 1; round <= 3; round++ {
		args := map[string]any{
			"project":  "github.com/acme/demo",
			"mode":     "diff",
			"base_ref": "master",
			"head_ref": "feature/review-me",
		}
		if round == 2 {
			args["serial_modules"] = true
		}
		payload, info, _ := callReview(args)
		if _, exists := payload["workflow_guidance"]; exists || info.WorkflowGuidance != "" {
			t.Fatalf("round %d should omit workflow_guidance, payload=%+v task=%q", round, payload, info.WorkflowGuidance)
		}
	}

	// Round 4 (full mode) combines FullReviewGuidanceGeneral + ReviewLessonReminderGuidance.
	payload4, info4, out4 := callReview(map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "full",
		"head_ref": "feature/review-me",
	})
	want4 := workflow.FullReviewGuidanceGeneral + " " + workflow.ReviewLessonReminderGuidance
	if payload4["workflow_guidance"] != want4 || info4.WorkflowGuidance != want4 {
		t.Fatalf("round 4 full guidance mismatch: payload=%q task=%q want=%q", payload4["workflow_guidance"], info4.WorkflowGuidance, want4)
	}
	if strings.Contains(out4, workflow.ReviewLessonReminderGuidance) {
		t.Fatalf("lesson reminder must not pollute review Output:\n%s", out4)
	}

	// Separate branch (design/docs-only) starts at round 1, no reminder.
	payloadOther, infoOther, _ := callReview(map[string]any{
		"project":  "github.com/acme/demo",
		"mode":     "diff",
		"base_ref": "master",
		"head_ref": "design/docs-only",
	})
	if _, exists := payloadOther["workflow_guidance"]; exists || infoOther.WorkflowGuidance != "" {
		t.Fatalf("other branch round 1 should omit guidance, payload=%+v task=%q", payloadOther, infoOther.WorkflowGuidance)
	}
}

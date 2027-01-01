package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestTasksUIBuiltinLoginRBACAndAPI(t *testing.T) {
	wsRoot := t.TempDir()
	repoA := filepath.Join(wsRoot, "github.com", "acme", "repo-a")
	repoB := filepath.Join(wsRoot, "github.com", "acme", "repo-b")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatalf("mkdir repoA: %v", err)
	}
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatalf("mkdir repoB: %v", err)
	}

	t.Setenv("TEST_TASKS_ADMIN_PASS_92", "super-secret-admin-pass")
	t.Setenv("TEST_TASKS_SIGNING_92", "super-secret-signing-key-32-bytes!!")

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "TEST_TASKS_ADMIN_PASS_92"
	cfg.Auth.OAuth.Builtin.SigningSecretEnv = "TEST_TASKS_SIGNING_92"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://oauth-redirect.googleusercontent.com/r/"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"dev-client": makeTestClientCfg(testClientPolicy{
			Role:            security.RoleDeveloper,
			AllowedProjects: []string{"github.com/acme/repo-a"},
		}),
		"rev-client": makeTestClientCfg(testClientPolicy{
			Role:            security.RoleReviewer,
			AllowedProjects: []string{"github.com/acme/repo-a"},
		}),
	}
	cfg.Workspace.Root = wsRoot
	cfg.Workspace.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/acme/repo-a", "github.com/acme/repo-b"})
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"
	cfg.Execution.BGTaskRetention = config.Duration{Duration: 48 * time.Hour}

	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:                  cfg.Auth.OAuth.PublicURL,
		MCPPath:                    cfg.Server.MCPPath,
		AdminPassword:              "super-secret-admin-pass",
		SigningSecret:              []byte("super-secret-signing-key-32-bytes!!"),
		AllowedRedirectURIPrefixes: cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes,
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "dev-client"},
			{ClientID: "rev-client"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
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
		BGTaskRetention:    48 * time.Hour,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	t.Cleanup(taskMgr.Shutdown)

	// Start one completed task in repo-a and one in repo-b (repo-b should be hidden from rev-client/dev-client).
	infoA, err := taskMgr.StartBG("", "github.com/acme/repo-a", "echo hello-from-a", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG repo-a: %v", err)
	}
	infoB, err := taskMgr.StartBG("", "github.com/acme/repo-b", "echo hello-from-b", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG repo-b: %v", err)
	}
	_, _ = taskMgr.WaitBG(context.Background(), infoA.ID, 0, 4096, 5*time.Second)
	_, _ = taskMgr.WaitBG(context.Background(), infoB.ID, 0, 4096, 5*time.Second)

	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:     "test",
		Config:      cfg,
		Auth:        oauthSrv,
		OAuthServer: oauthSrv,
		Workspace:   wsSvc,
		Tasks:       taskMgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. Unauthenticated GET /tasks redirects to /tasks/login; GET /tasks/api returns 401.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/tasks", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/tasks/login" {
		t.Fatalf("expected 303 redirect to /tasks/login, got %d (%q)", rec.Code, rec.Header().Get("Location"))
	}
	recAPI := httptest.NewRecorder()
	handler.ServeHTTP(recAPI, httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api", nil))
	if recAPI.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /tasks/api, got %d", recAPI.Code)
	}

	// 2. Fetch login page & extract CSRF token + cookie.
	recLoginGet := httptest.NewRecorder()
	handler.ServeHTTP(recLoginGet, httptest.NewRequest(http.MethodGet, "http://localhost/tasks/login", nil))
	if recLoginGet.Code != http.StatusOK {
		t.Fatalf("GET /tasks/login expected 200, got %d", recLoginGet.Code)
	}
	csrfRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := csrfRe.FindStringSubmatch(recLoginGet.Body.String())
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in login HTML")
	}
	csrfTok := m[1]
	csrfCookies := recLoginGet.Result().Cookies()

	// 3. Invalid client_id or password fails with 401.
	badForm := url.Values{"csrf_token": {csrfTok}, "client_id": {"unknown-client"}, "password": {"super-secret-admin-pass"}}
	badReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Sec-Fetch-Site", "same-origin")
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range csrfCookies {
		badReq.AddCookie(c)
	}
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, badReq)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown client_id, got %d", recBad.Code)
	}

	// Refresh CSRF token for valid reviewer login.
	m2 := csrfRe.FindStringSubmatch(recBad.Body.String())
	csrfTok = m2[1]
	csrfCookies = recBad.Result().Cookies()

	// 4. Valid login as rev-client (client_id + admin password) issues session cookie.
	okForm := url.Values{"csrf_token": {csrfTok}, "client_id": {"rev-client"}, "password": {"super-secret-admin-pass"}}
	okReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(okForm.Encode()))
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range csrfCookies {
		okReq.AddCookie(c)
	}
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, okReq)
	if recOK.Code != http.StatusSeeOther || recOK.Header().Get("Location") != "/tasks" {
		t.Fatalf("expected 303 redirect to /tasks after login, got %d", recOK.Code)
	}
	sessCookies := recOK.Result().Cookies()
	if len(sessCookies) == 0 {
		t.Fatalf("expected session cookie after login")
	}

	// 5. Authenticated /tasks/api sees only repo-a (filtered by rev-client allowed_projects) and can_kill=false.
	apiReq := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api", nil)
	for _, c := range sessCookies {
		apiReq.AddCookie(c)
	}
	recList := httptest.NewRecorder()
	handler.ServeHTTP(recList, apiReq)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /tasks/api expected 200, got %d: %s", recList.Code, recList.Body.String())
	}
	var listResp struct {
		Tasks   []task.BGTaskInfo `json:"tasks"`
		CanKill bool              `json:"can_kill"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal /tasks/api: %v", err)
	}
	if listResp.CanKill {
		t.Fatalf("expected can_kill=false for reviewer client")
	}
	if len(listResp.Tasks) != 1 || listResp.Tasks[0].ID != infoA.ID {
		t.Fatalf("expected only repo-a task %s, got %+v", infoA.ID, listResp.Tasks)
	}

	// 6. Detail endpoint for repo-a works; repo-b and unknown IDs return uniform 404 (no existence oracle); kill denied for reviewer.
	detReq := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api/"+infoA.ID, nil)
	for _, c := range sessCookies {
		detReq.AddCookie(c)
	}
	recDet := httptest.NewRecorder()
	handler.ServeHTTP(recDet, detReq)
	if recDet.Code != http.StatusOK || !strings.Contains(recDet.Body.String(), "hello-from-a") {
		t.Fatalf("expected 200 with hello-from-a, got %d: %s", recDet.Code, recDet.Body.String())
	}

	detBReq := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api/"+infoB.ID, nil)
	for _, c := range sessCookies {
		detBReq.AddCookie(c)
	}
	recDetB := httptest.NewRecorder()
	handler.ServeHTTP(recDetB, detBReq)
	if recDetB.Code != http.StatusNotFound {
		t.Fatalf("expected uniform 404 for cross-project repo-b task, got %d: %s", recDetB.Code, recDetB.Body.String())
	}

	detUnknownReq := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api/bg-does-not-exist", nil)
	for _, c := range sessCookies {
		detUnknownReq.AddCookie(c)
	}
	recDetUnknown := httptest.NewRecorder()
	handler.ServeHTTP(recDetUnknown, detUnknownReq)
	if recDetUnknown.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown task, got %d", recDetUnknown.Code)
	}
	if recDetB.Body.String() != recDetUnknown.Body.String() {
		t.Fatalf("expected identical response body for cross-project and unknown task IDs, got %q vs %q", recDetB.Body.String(), recDetUnknown.Body.String())
	}

	killReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/api/"+infoA.ID+"/kill", nil)
	killReq.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range sessCookies {
		killReq.AddCookie(c)
	}
	recKill := httptest.NewRecorder()
	handler.ServeHTTP(recKill, killReq)
	if recKill.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for reviewer kill, got %d", recKill.Code)
	}

	// Method and RBAC checks must execute before task existence lookup (no 404 oracle).
	killNonExistent := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/api/bg-does-not-exist/kill", nil)
	killNonExistent.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range sessCookies {
		killNonExistent.AddCookie(c)
	}
	recKillNonExistent := httptest.NewRecorder()
	handler.ServeHTTP(recKillNonExistent, killNonExistent)
	if recKillNonExistent.Code != http.StatusForbidden {
		t.Fatalf("expected 403 (not 404) for unauthorized kill on nonexistent task, got %d", recKillNonExistent.Code)
	}

	wrongMethodReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/api/bg-does-not-exist", nil)
	wrongMethodReq.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range sessCookies {
		wrongMethodReq.AddCookie(c)
	}
	recWrongMethod := httptest.NewRecorder()
	handler.ServeHTTP(recWrongMethod, wrongMethodReq)
	if recWrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 (not 404) for POST to detail endpoint, got %d", recWrongMethod.Code)
	}

	// Unknown subpath under /tasks/ returns 404.
	unknownReq := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/does-not-exist", nil)
	for _, c := range sessCookies {
		unknownReq.AddCookie(c)
	}
	recUnknown := httptest.NewRecorder()
	handler.ServeHTTP(recUnknown, unknownReq)
	if recUnknown.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown tasks subpath, got %d", recUnknown.Code)
	}
}

func TestBuildAsyncHintDynamicNotifications(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"

	ch, urlStr, hint := buildAsyncHint(cfg, "Task")
	if len(ch) != 0 || urlStr != "https://mcp.example.com/tasks" || !strings.Contains(hint, "no completion notifications configured") || !strings.Contains(hint, "https://mcp.example.com/tasks") {
		t.Fatalf("unexpected none hint: ch=%v url=%q hint=%q", ch, urlStr, hint)
	}

	cfg.Notifications.Webhook.Enabled = true
	ch, _, hint = buildAsyncHint(cfg, "Review")
	if len(ch) != 1 || ch[0] != "webhook" || !strings.Contains(hint, "Webhook notifications are enabled") {
		t.Fatalf("unexpected webhook-only hint: ch=%v hint=%q", ch, hint)
	}

	cfg.Notifications.Email.Enabled = true
	ch, _, hint = buildAsyncHint(cfg, "Task")
	if len(ch) != 2 || !strings.Contains(hint, "email + webhook") {
		t.Fatalf("unexpected email+webhook hint: ch=%v hint=%q", ch, hint)
	}
}

func TestTasksUISecurityHardeningNonceBodyLimitAndLogoutCSRF(t *testing.T) {
	wsRoot := t.TempDir()
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://oauth-redirect.googleusercontent.com/r/"}
	cfg.Workspace.Root = wsRoot
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"

	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:                  cfg.Auth.OAuth.PublicURL,
		MCPPath:                    cfg.Server.MCPPath,
		AdminPassword:              "super-secret-admin-pass",
		SigningSecret:              []byte("super-secret-signing-key-32-bytes!!"),
		AllowedRedirectURIPrefixes: cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes,
		Clients:                    []security.BuiltinOAuthClient{{ClientID: "dev-client"}},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 5,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(taskMgr.Shutdown)

	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:     "test",
		Config:      cfg,
		Auth:        oauthSrv,
		OAuthServer: oauthSrv,
		Workspace:   workspace.NewService(guard),
		Tasks:       taskMgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. Per-request unique CSP nonce on GET /tasks/login (no 'unsafe-inline')
	nonceRe := regexp.MustCompile(`'nonce-([^']+)'`)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "http://localhost/tasks/login", nil))
	if gotRP := rec1.Header().Get("Referrer-Policy"); gotRP != "same-origin" {
		t.Fatalf("GET /tasks/login Referrer-Policy = %q, want %q", gotRP, "same-origin")
	}
	csp1 := rec1.Header().Get("Content-Security-Policy")
	if strings.Contains(csp1, "unsafe-inline") {
		t.Fatalf("login CSP must not allow unsafe-inline: %q", csp1)
	}
	m1 := nonceRe.FindStringSubmatch(csp1)
	if len(m1) != 2 || !strings.Contains(rec1.Body.String(), `<style nonce="`+m1[1]+`">`) {
		t.Fatalf("login CSP nonce missing or mismatched: csp=%q", csp1)
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://localhost/tasks/login", nil))
	m2 := nonceRe.FindStringSubmatch(rec2.Header().Get("Content-Security-Policy"))
	if len(m2) != 2 || m2[1] == m1[1] {
		t.Fatalf("expected unique per-request CSP nonce, got %q and %q", m1[1], m2[1])
	}

	// 2. Oversized POST /tasks/login (> 16 KiB) rejected with 413
	bigBody := "client_id=dev-client&password=" + strings.Repeat("a", maxTasksLoginBodyBytes+1024)
	bigReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(bigBody))
	bigReq.Header.Set("Sec-Fetch-Site", "same-origin")
	bigReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recBig := httptest.NewRecorder()
	handler.ServeHTTP(recBig, bigReq)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized /tasks/login body, got %d", recBig.Code)
	}

	// 3. Log in, inspect GET /tasks CSP nonce matching <style> & <script>, and verify /tasks/logout CSRF protection
	csrfRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	loginCSRF := csrfRe.FindStringSubmatch(rec2.Body.String())[1]
	loginForm := url.Values{"csrf_token": {loginCSRF}, "client_id": {"dev-client"}, "password": {"super-secret-admin-pass"}}
	// Verify Origin: null is still strictly rejected by CSRFGuardMiddleware (no CSRF weakening).
	nullOriginReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(loginForm.Encode()))
	nullOriginReq.Header.Set("Origin", "null")
	nullOriginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	nullOriginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range rec2.Result().Cookies() {
		nullOriginReq.AddCookie(c)
	}
	recNullOrigin := httptest.NewRecorder()
	handler.ServeHTTP(recNullOrigin, nullOriginReq)
	if recNullOrigin.Code != http.StatusForbidden {
		t.Fatalf("POST /tasks/login with Origin: null expected 403, got %d", recNullOrigin.Code)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(loginForm.Encode()))
	loginReq.Header.Set("Origin", "https://mcp.example.com")
	loginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range rec2.Result().Cookies() {
		loginReq.AddCookie(c)
	}
	recLogin := httptest.NewRecorder()
	handler.ServeHTTP(recLogin, loginReq)
	if recLogin.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid login, got %d", recLogin.Code)
	}
	sessCookies := recLogin.Result().Cookies()

	pageReq := httptest.NewRequest(http.MethodGet, "http://localhost/tasks", nil)
	for _, c := range sessCookies {
		pageReq.AddCookie(c)
	}
	recPage := httptest.NewRecorder()
	handler.ServeHTTP(recPage, pageReq)
	if recPage.Code != http.StatusOK {
		t.Fatalf("GET /tasks expected 200, got %d", recPage.Code)
	}
	if gotRP := recPage.Header().Get("Referrer-Policy"); gotRP != "same-origin" {
		t.Fatalf("GET /tasks Referrer-Policy = %q, want %q", gotRP, "same-origin")
	}
	pageCSP := recPage.Header().Get("Content-Security-Policy")
	if strings.Contains(pageCSP, "unsafe-inline") {
		t.Fatalf("dashboard CSP must not allow unsafe-inline: %q", pageCSP)
	}
	mp := nonceRe.FindStringSubmatch(pageCSP)
	if len(mp) != 2 ||
		!strings.Contains(recPage.Body.String(), `<style nonce="`+mp[1]+`">`) ||
		!strings.Contains(recPage.Body.String(), `<script nonce="`+mp[1]+`">`) {
		t.Fatalf("dashboard HTML style/script nonce mismatch with CSP %q", pageCSP)
	}

	// Verify login CSRF cookie stays short-lived (600s) while dashboard logout CSRF cookie matches the 24h session TTL.
	var loginCSRFMaxAge, pageCSRFMaxAge int
	for _, c := range rec1.Result().Cookies() {
		if c.Name == "workspace_mcp_tasks_csrf" {
			loginCSRFMaxAge = c.MaxAge
		}
	}
	for _, c := range recPage.Result().Cookies() {
		if c.Name == "workspace_mcp_tasks_csrf" {
			pageCSRFMaxAge = c.MaxAge
		}
	}
	if loginCSRFMaxAge != 600 {
		t.Fatalf("expected login CSRF cookie MaxAge=600, got %d", loginCSRFMaxAge)
	}
	if want := int(tasksDashboardSessionTTL.Seconds()); pageCSRFMaxAge != want {
		t.Fatalf("expected dashboard logout CSRF cookie MaxAge=%d, got %d", want, pageCSRFMaxAge)
	}

	// GET /tasks/logout -> 405 (authenticated session reaches method check)
	recLogoutGet := httptest.NewRecorder()
	logoutGetReq := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/logout", nil)
	for _, c := range sessCookies {
		logoutGetReq.AddCookie(c)
	}
	handler.ServeHTTP(recLogoutGet, logoutGetReq)
	if recLogoutGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /tasks/logout expected 405, got %d", recLogoutGet.Code)
	}

	// POST /tasks/logout without CSRF token -> 403
	badLogoutReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/logout", strings.NewReader(""))
	badLogoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range sessCookies {
		badLogoutReq.AddCookie(c)
	}
	recBadLogout := httptest.NewRecorder()
	handler.ServeHTTP(recBadLogout, badLogoutReq)
	if recBadLogout.Code != http.StatusForbidden {
		t.Fatalf("POST /tasks/logout without CSRF expected 403, got %d", recBadLogout.Code)
	}

	// POST /tasks/logout with valid CSRF token + cookie -> 303
	logoutCSRF := csrfRe.FindStringSubmatch(recPage.Body.String())[1]
	okLogoutReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/logout", strings.NewReader(url.Values{"csrf_token": {logoutCSRF}}.Encode()))
	okLogoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okLogoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range sessCookies {
		okLogoutReq.AddCookie(c)
	}
	for _, c := range recPage.Result().Cookies() {
		okLogoutReq.AddCookie(c)
	}
	recOKLogout := httptest.NewRecorder()
	handler.ServeHTTP(recOKLogout, okLogoutReq)
	if recOKLogout.Code != http.StatusSeeOther || recOKLogout.Header().Get("Location") != "/tasks/login" {
		t.Fatalf("POST /tasks/logout with valid CSRF expected 303 -> /tasks/login, got %d (%q)", recOKLogout.Code, recOKLogout.Header().Get("Location"))
	}
}

func TestTasksAPIToolLevelRBAC(t *testing.T) {
	root := t.TempDir()
	repoA := filepath.Join(root, "github.com", "acme", "repo-a")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatalf("mkdir repo-a: %v", err)
	}

	t.Setenv("TEST_RBAC_ADMIN_PASS", "super-secret-admin-pass-1234")
	t.Setenv("TEST_RBAC_SIGN_SECRET", "0123456789abcdef0123456789abcdef")

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "TEST_RBAC_ADMIN_PASS"
	cfg.Auth.OAuth.Builtin.SigningSecretEnv = "TEST_RBAC_SIGN_SECRET"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://client.example.com/cb/"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"limited-client": {
			AllowedProjects: config.AllowlistFromSlice([]string{"github.com/acme/repo-a"}),
			AllowedTools:    config.AllowlistFromSlice([]string{"read_file"}),
		},
	}
	cfg.Workspace.Root = root
	cfg.Workspace.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/acme/repo-a"})
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"

	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:                  cfg.Auth.OAuth.PublicURL,
		MCPPath:                    cfg.Server.MCPPath,
		AdminPassword:              "super-secret-admin-pass-1234",
		SigningSecret:              []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIPrefixes: cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes,
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "limited-client"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	guard, err := security.NewPathGuard(root, cfg.Workspace.AllowedProjects)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET"})
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 10,
		BGTaskRetention:    time.Hour,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	infoA, err := mgr.StartBG("", "github.com/acme/repo-a", "echo hi", 5*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	_, _ = mgr.WaitBG(context.Background(), infoA.ID, 0, 4096, 5*time.Second)

	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:     "test",
		Config:      cfg,
		Auth:        oauthSrv,
		OAuthServer: oauthSrv,
		Workspace:   workspace.NewService(guard),
		Tasks:       mgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// Login as limited-client via /tasks/login to obtain dashboard session cookies.
	recLoginGet := httptest.NewRecorder()
	handler.ServeHTTP(recLoginGet, httptest.NewRequest(http.MethodGet, "http://localhost/tasks/login", nil))
	if recLoginGet.Code != http.StatusOK {
		t.Fatalf("GET /tasks/login expected 200, got %d", recLoginGet.Code)
	}
	csrfRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := csrfRe.FindStringSubmatch(recLoginGet.Body.String())
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in login HTML")
	}
	form := url.Values{
		"csrf_token": {m[1]},
		"client_id":  {"limited-client"},
		"password":   {"super-secret-admin-pass-1234"},
	}
	loginReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(form.Encode()))
	loginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range recLoginGet.Result().Cookies() {
		loginReq.AddCookie(c)
	}
	recLoginPost := httptest.NewRecorder()
	handler.ServeHTTP(recLoginPost, loginReq)
	if recLoginPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /tasks/login expected 303, got %d", recLoginPost.Code)
	}
	sessCookies := recLoginPost.Result().Cookies()

	reqList := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api", nil)
	for _, c := range sessCookies {
		reqList.AddCookie(c)
	}
	recList := httptest.NewRecorder()
	handler.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusForbidden {
		t.Fatalf("GET /tasks/api without bg_task expected 403, got %d: %s", recList.Code, recList.Body.String())
	}

	reqDetail := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api/"+infoA.ID, nil)
	for _, c := range sessCookies {
		reqDetail.AddCookie(c)
	}
	recDetail := httptest.NewRecorder()
	handler.ServeHTTP(recDetail, reqDetail)
	if recDetail.Code != http.StatusForbidden {
		t.Fatalf("GET /tasks/api/{id} without bg_task expected 403, got %d: %s", recDetail.Code, recDetail.Body.String())
	}
}

func TestTasksDashboardRedesignedElementsAndCSP(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = root
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 5,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(taskMgr.Shutdown)

	verifier, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}

	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:   "v0.5.0-test",
		Config:    cfg,
		Auth:      verifier,
		Workspace: workspace.NewService(guard),
		Tasks:     taskMgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/tasks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /tasks expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`id="kpi-grid"`,
		`id="search-input"`,
		`id="project-filter"`,
		`id="error-banner"`,
		`id="btn-theme"`,
		`id="btn-pause"`,
		`href="/icon.svg"`,
		`src="/icon.svg"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("redesigned /tasks HTML missing expected element %q", want)
		}
	}
	if strings.Contains(body, "onclick=") || strings.Contains(body, "style=") {
		t.Fatalf("redesigned /tasks HTML must not contain inline event handlers or style attributes")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("dashboard CSP must not contain unsafe-inline: %q", csp)
	}
}

func TestTasksAPIKillHidesOutOfScopeTaskExistence(t *testing.T) {
	root := t.TempDir()
	repoA := filepath.Join(root, "github.com", "acme", "repo-a")
	repoB := filepath.Join(root, "github.com", "acme", "repo-b")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatalf("mkdir repo-a: %v", err)
	}
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatalf("mkdir repo-b: %v", err)
	}

	t.Setenv("TEST_KILL_ORACLE_ADMIN_PASS", "super-secret-admin-pass-1234")
	t.Setenv("TEST_KILL_ORACLE_SIGN_SECRET", "0123456789abcdef0123456789abcdef")

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "TEST_KILL_ORACLE_ADMIN_PASS"
	cfg.Auth.OAuth.Builtin.SigningSecretEnv = "TEST_KILL_ORACLE_SIGN_SECRET"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://client.example.com/cb/"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"repo-a-writer": {
			AllowedProjects: config.AllowlistFromSlice([]string{"github.com/acme/repo-a"}),
			AllowedTools:    config.AllowlistFromSlice([]string{"bg_task", "start_bg"}),
		},
	}
	cfg.Workspace.Root = root
	cfg.Workspace.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/acme/repo-a", "github.com/acme/repo-b"})
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"

	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:                  cfg.Auth.OAuth.PublicURL,
		MCPPath:                    cfg.Server.MCPPath,
		AdminPassword:              "super-secret-admin-pass-1234",
		SigningSecret:              []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIPrefixes: cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes,
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "repo-a-writer"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	guard, err := security.NewPathGuard(root, cfg.Workspace.AllowedProjects)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET"})
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 10,
		BGTaskRetention:    time.Hour,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	infoB, err := mgr.StartBG("", "github.com/acme/repo-b", "sleep 10", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG repo-b: %v", err)
	}
	t.Cleanup(func() {
		_, _ = mgr.KillBG(infoB.ID)
		_, _ = mgr.WaitBG(context.Background(), infoB.ID, 0, 1024, 5*time.Second)
	})

	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:     "test",
		Config:      cfg,
		Auth:        oauthSrv,
		OAuthServer: oauthSrv,
		Workspace:   workspace.NewService(guard),
		Tasks:       mgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// Login as repo-a-writer via /tasks/login.
	recLoginGet := httptest.NewRecorder()
	handler.ServeHTTP(recLoginGet, httptest.NewRequest(http.MethodGet, "http://localhost/tasks/login", nil))
	csrfRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := csrfRe.FindStringSubmatch(recLoginGet.Body.String())
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in login HTML")
	}
	form := url.Values{
		"csrf_token": {m[1]},
		"client_id":  {"repo-a-writer"},
		"password":   {"super-secret-admin-pass-1234"},
	}
	loginReq := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(form.Encode()))
	loginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range recLoginGet.Result().Cookies() {
		loginReq.AddCookie(c)
	}
	recLoginPost := httptest.NewRecorder()
	handler.ServeHTTP(recLoginPost, loginReq)
	if recLoginPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /tasks/login expected 303, got %d", recLoginPost.Code)
	}
	sessCookies := recLoginPost.Result().Cookies()

	doKill := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/api/"+id+"/kill", nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		for _, c := range sessCookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	recOutOfScope := doKill(infoB.ID)
	recMissing := doKill("bg-does-not-exist")
	if recOutOfScope.Code != http.StatusNotFound || recMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for both out-of-scope and missing kill, got outOfScope=%d (%s) missing=%d (%s)",
			recOutOfScope.Code, recOutOfScope.Body.String(), recMissing.Code, recMissing.Body.String())
	}
	if recOutOfScope.Body.String() != recMissing.Body.String() {
		t.Fatalf("kill error body leaked task existence: outOfScope=%q vs missing=%q",
			recOutOfScope.Body.String(), recMissing.Body.String())
	}
}

func TestTasksDashboardAndIconPublicBaseFallbackToAuthPublicOrigin(t *testing.T) {
	cfg := config.Default()
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"
	cfg.Auth.PublicOrigin = "https://cf-only.example.com"

	if got := tasksDashboardPublicURL(cfg); got != "https://cf-only.example.com/tasks" {
		t.Fatalf("tasksDashboardPublicURL fallback: got %q, want %q", got, "https://cf-only.example.com/tasks")
	}
	if got := resolvePublicBaseURL(cfg); got != "https://cf-only.example.com" {
		t.Fatalf("resolvePublicBaseURL fallback: got %q, want %q", got, "https://cf-only.example.com")
	}
}

func TestResolvePublicBaseURLPrefersPreviewPathPrefixOverAuthPublicOrigin(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.PublicOrigin = "https://proxy.example.com"
	cfg.Preview.PublicURL = "https://proxy.example.com/mcp-prefix/"
	if got := resolvePublicBaseURL(cfg); got != "https://proxy.example.com/mcp-prefix" {
		t.Fatalf("resolvePublicBaseURL precedence: got %q, want %q", got, "https://proxy.example.com/mcp-prefix")
	}
}

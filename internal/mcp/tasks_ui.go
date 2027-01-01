package mcp

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

const (
	tasksDashboardSessionTTL = 24 * time.Hour
	tasksOutputMaxBytes      = 32768
	maxTasksLoginBodyBytes   = 16 * 1024 // 16 KiB cap for /tasks/login and /tasks/logout POST bodies
)

var (
	errTasksUIAccessDenied = errors.New("access denied for task project")
	tailBGAuthorizedFn     = func(m *task.Manager, id string, maxBytes int, authorize func(info task.BGTaskInfo) error) (*task.PollResult, error) {
		return m.TailBGAuthorizedInfo(id, maxBytes, authorize)
	}
)

// configuredNotifications returns the enabled async notification channel names (e.g. ["email", "webhook"]).
func configuredNotifications(cfg *config.Config) []string {
	if cfg == nil {
		return []string{}
	}
	channels := make([]string, 0, 2)
	if cfg.Notifications.Email.Enabled {
		channels = append(channels, "email")
	}
	if cfg.Notifications.Webhook.Enabled {
		channels = append(channels, "webhook")
	}
	return channels
}

// tasksDashboardPublicURL returns the full public URL to the /tasks status page when enabled and public_url is known.
func tasksDashboardPublicURL(cfg *config.Config) string {
	if cfg == nil || !cfg.Server.TasksUIEnabled {
		return ""
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.Auth.OAuth.PublicURL), "/")
	if base == "" {
		//Why: Align /tasks dashboard URL derivation with auth.public_origin for non-OAuth
		// (e.g. Cloudflare Access) deployments that set auth.public_origin instead of oauth.public_url.
		base = strings.TrimRight(strings.TrimSpace(cfg.Auth.PublicOrigin), "/")
	}
	if base == "" {
		return ""
	}
	p := normalizeTasksPath(cfg.Server.TasksPath)
	return base + p
}

// buildAsyncHint returns (notifications, tasksURL, hint) tailored to the server's actual notification config.
func buildAsyncHint(cfg *config.Config, kind string) ([]string, string, string) {
	channels := configuredNotifications(cfg)
	tasksURL := tasksDashboardPublicURL(cfg)

	hasEmail := false
	hasWebhook := false
	for _, ch := range channels {
		switch ch {
		case "email":
			hasEmail = true
		case "webhook":
			hasWebhook = true
		}
	}

	var b strings.Builder
	switch {
	case hasEmail && hasWebhook:
		fmt.Fprintf(&b, "%s is running asynchronously. Completion notifications are enabled (email + webhook); do not block waiting—end this turn or check via bg_task(action=wait|list|kill).", kind)
	case hasEmail:
		fmt.Fprintf(&b, "%s is running asynchronously. Email completion notifications are enabled; do not block waiting—end this turn to await wake-up or check via bg_task(action=wait|list|kill).", kind)
	case hasWebhook:
		fmt.Fprintf(&b, "%s is running asynchronously. Webhook notifications are enabled (no email wake-up); tell the user they will be alerted via webhook and use bg_task(action=wait|list) when they follow up.", kind)
	default:
		fmt.Fprintf(&b, "%s is running asynchronously with no completion notifications configured. Return the task_id to the user so they can check progress later via bg_task(action=wait|list).", kind)
	}
	if tasksURL != "" {
		fmt.Fprintf(&b, " Live status dashboard: %s", tasksURL)
	}
	return channels, tasksURL, b.String()
}

func normalizeTasksPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/tasks"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/tasks"
	}
	return p
}

type tasksLoginTemplateData struct {
	TasksPath string
	ClientID  string
	CSRFToken string
	CSPNonce  string
	Error     string
}

type tasksPageTemplateData struct {
	TasksPath  string
	ClientID   string
	ShowLogout bool
	CSRFToken  string
	CSPNonce   string
	Retention  string
	Version    string
}

//go:embed templates/tasks_login.html templates/tasks_dashboard.html
var tasksTemplatesFS embed.FS

var (
	tasksLoginTmpl     = template.Must(template.ParseFS(tasksTemplatesFS, "templates/tasks_login.html"))
	tasksDashboardTmpl = template.Must(template.ParseFS(tasksTemplatesFS, "templates/tasks_dashboard.html"))
)

type tasksUIHandler struct {
	deps            Dependencies
	authz           *security.ClientAuthorizer
	basePath        string
	ver             string
	retentionStr    string
	useBuiltinLogin bool
}

func registerTasksUIRoutes(reg routeRegistrar, deps Dependencies, authz *security.ClientAuthorizer) error {
	if deps.Config == nil || !deps.Config.Server.TasksUIEnabled || deps.Tasks == nil {
		return nil
	}
	basePath := normalizeTasksPath(deps.Config.Server.TasksPath)
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}
	retentionStr := deps.Config.Execution.BGTaskRetention.String()
	if deps.Config.Execution.BGTaskRetention.Duration <= 0 {
		retentionStr = fmt.Sprintf("count-only (max %d)", deps.Config.Execution.MaxRetainedBGTasks)
	}
	h := &tasksUIHandler{
		deps:            deps,
		authz:           authz,
		basePath:        basePath,
		ver:             ver,
		retentionStr:    retentionStr,
		useBuiltinLogin: deps.OAuthServer != nil && !deps.Config.Auth.LocalDevBypass,
	}

	loginRedirect := ""
	if h.useBuiltinLogin {
		loginRedirect = basePath + "/login"
		//Why: Login accepts GET (safe, exempt from CSRF) and POST (state-changing browser form,
		// enforced by CSRFGuardMiddleware via AuthModeNone + csrfProtected: true).
		if err := reg(basePath+"/login", security.RouteAuthConfig{Mode: security.AuthModeNone}, true, http.HandlerFunc(h.handleLogin)); err != nil {
			return err
		}
		if err := reg(basePath+"/logout", security.RouteAuthConfig{Mode: security.AuthModeDashboard}, true, http.HandlerFunc(h.handleLogout)); err != nil {
			return err
		}
	}

	pageCfg := security.RouteAuthConfig{Mode: security.AuthModeDashboard, UnauthRedirectTo: loginRedirect}
	apiCfg := security.RouteAuthConfig{Mode: security.AuthModeDashboard}
	routes := []struct {
		pattern string
		cfg     security.RouteAuthConfig
		handler http.Handler
	}{
		{basePath, pageCfg, http.HandlerFunc(h.handleDashboardPage)},
		{basePath + "/", pageCfg, http.HandlerFunc(h.handleDashboardPage)},
		{basePath + "/api", apiCfg, http.HandlerFunc(h.handleAPIList)},
		{basePath + "/api/", apiCfg, http.HandlerFunc(h.handleAPITask)},
	}
	for _, rt := range routes {
		if err := reg(rt.pattern, rt.cfg, true, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

func (h *tasksUIHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	nonce, err := generateCSPNonce()
	if err != nil {
		http.Error(w, "failed to initialize security nonce", http.StatusInternalServerError)
		return
	}
	setDashboardSecurityHeaders(w, nonce, false)
	switch r.Method {
	case http.MethodGet:
		if _, ok := h.deps.OAuthServer.VerifyDashboardSessionCookie(r); ok {
			http.Redirect(w, r, h.basePath, http.StatusSeeOther)
			return
		}
		//Why: Reuse an existing valid CSRF cookie across concurrent login tabs instead of
		// rotating on every GET /tasks/login, preventing one tab from invalidating another.
		csrfTok, err := h.deps.OAuthServer.EnsureDashboardCSRFCookieWithTTL(w, r, h.basePath, 0)
		if err != nil {
			http.Error(w, "failed to initialize session", http.StatusInternalServerError)
			return
		}
		renderTasksLogin(w, http.StatusOK, tasksLoginTemplateData{
			TasksPath: h.basePath,
			CSRFToken: csrfTok,
			CSPNonce:  nonce,
		})
	case http.MethodPost:
		h.handleLoginPost(w, r, nonce)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *tasksUIHandler) handleLoginPost(w http.ResponseWriter, r *http.Request, nonce string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTasksLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	clientID := strings.TrimSpace(r.PostFormValue("client_id"))
	password := r.PostFormValue("password")
	csrfTok := r.PostFormValue("csrf_token")
	if !h.deps.OAuthServer.VerifyDashboardCSRF(r, csrfTok) {
		newTok, _ := h.deps.OAuthServer.IssueDashboardCSRFCookie(w, h.basePath)
		renderTasksLogin(w, http.StatusForbidden, tasksLoginTemplateData{
			TasksPath: h.basePath,
			ClientID:  clientID,
			CSRFToken: newTok,
			CSPNonce:  nonce,
			Error:     "Invalid or expired session token. Please try again.",
		})
		return
	}
	rateLimited, ok := h.deps.OAuthServer.VerifyDashboardLogin(r, clientID, password)
	if rateLimited {
		newTok, _ := h.deps.OAuthServer.IssueDashboardCSRFCookie(w, h.basePath)
		renderTasksLogin(w, http.StatusTooManyRequests, tasksLoginTemplateData{
			TasksPath: h.basePath,
			ClientID:  clientID,
			CSRFToken: newTok,
			CSPNonce:  nonce,
			Error:     "Too many failed login attempts. Please wait and try again.",
		})
		return
	}
	if !ok {
		newTok, _ := h.deps.OAuthServer.IssueDashboardCSRFCookie(w, h.basePath)
		renderTasksLogin(w, http.StatusUnauthorized, tasksLoginTemplateData{
			TasksPath: h.basePath,
			ClientID:  clientID,
			CSRFToken: newTok,
			CSPNonce:  nonce,
			Error:     "Invalid client ID or admin password.",
		})
		return
	}
	if err := h.deps.OAuthServer.IssueDashboardSessionCookie(w, h.basePath, clientID, tasksDashboardSessionTTL); err != nil {
		http.Error(w, "failed to create session", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, h.basePath, http.StatusSeeOther)
}

func (h *tasksUIHandler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTasksLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	if !h.deps.OAuthServer.VerifyDashboardCSRF(r, r.PostFormValue("csrf_token")) {
		http.Error(w, "invalid or missing CSRF token", http.StatusForbidden)
		return
	}
	h.deps.OAuthServer.RevokeDashboardSessionCookie(r)
	h.deps.OAuthServer.ClearDashboardSessionCookie(w, h.basePath)
	http.Redirect(w, r, h.basePath+"/login", http.StatusSeeOther)
}

func (h *tasksUIHandler) handleDashboardPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != h.basePath && r.URL.Path != h.basePath+"/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nonce, err := generateCSPNonce()
	if err != nil {
		http.Error(w, "failed to initialize security nonce", http.StatusInternalServerError)
		return
	}
	var logoutCSRF string
	if h.useBuiltinLogin {
		logoutCSRF, err = h.deps.OAuthServer.EnsureDashboardCSRFCookieWithTTL(w, r, h.basePath, tasksDashboardSessionTTL)
		if err != nil {
			http.Error(w, "failed to initialize CSRF token", http.StatusInternalServerError)
			return
		}
	}
	setDashboardSecurityHeaders(w, nonce, true)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = tasksDashboardTmpl.Execute(w, tasksPageTemplateData{
		TasksPath:  h.basePath,
		ClientID:   security.OAuthClientIDFromContext(r.Context()),
		ShowLogout: h.useBuiltinLogin,
		CSRFToken:  logoutCSRF,
		CSPNonce:   nonce,
		Retention:  h.retentionStr,
		Version:    h.ver,
	})
}

func renderTasksLogin(w http.ResponseWriter, status int, data tasksLoginTemplateData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = tasksLoginTmpl.Execute(w, data)
}

func generateCSPNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func setDashboardSecurityHeaders(w http.ResponseWriter, nonce string, allowScript bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	//Why: Referrer-Policy: no-referrer causes Safari/WebKit to send Origin: null on
	// same-origin <form method="POST"> submissions (/tasks/login, /tasks/logout), which
	// CSRFGuardMiddleware strictly rejects. same-origin preserves zero cross-origin Referer
	// leakage while keeping the real Origin header on same-origin form POSTs.
	w.Header().Set("Referrer-Policy", "same-origin")
	if allowScript {
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'", nonce, nonce))
	} else {
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; img-src 'self'; frame-ancestors 'none'", nonce))
	}
}

package mcp

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"sort"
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
	tailBGAuthorizedFn     = func(m *task.Manager, id string, maxBytes int, authorize func(project string) error) (*task.PollResult, error) {
		return m.TailBGAuthorized(id, maxBytes, authorize)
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

func registerTasksUIRoutes(mux *http.ServeMux, deps Dependencies, authz *security.ClientAuthorizer) {
	if deps.Config == nil || !deps.Config.Server.TasksUIEnabled || deps.Tasks == nil {
		return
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

	useBuiltinLogin := deps.OAuthServer != nil && !deps.Config.Auth.LocalDevBypass
	allowCFAuth := strings.EqualFold(strings.TrimSpace(deps.Config.Auth.Mode), "both")

	// Authenticate helper: passes (clientID, isBearerAuth) to next.
	// Supports builtin signed session cookie first; otherwise falls back to deps.Auth middleware.
	withTasksAuth := func(isHTML bool, next func(http.ResponseWriter, *http.Request, string, bool)) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if deps.Config.Auth.LocalDevBypass {
				next(w, r, "", false)
				return
			}
			if useBuiltinLogin {
				if cid, ok := deps.OAuthServer.VerifyDashboardSessionCookie(r); ok {
					next(w, r, cid, false)
					return
				}
				// Also allow Bearer token on JSON API endpoints (e.g. curl/scripts).
				if !isHTML && strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ") {
					deps.Auth.Middleware(http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
						next(w2, r2, security.OAuthClientIDFromContext(r2.Context()), security.IsBearerAuthenticated(r2.Context()))
					})).ServeHTTP(w, r)
					return
				}
				// In auth.mode=both with built-in OAuth, also accept Cloudflare Access credentials
				// (CF_Authorization cookie or Cf-Access-Jwt-Assertion header) on HTML and JSON routes.
				hasCFCred := strings.TrimSpace(r.Header.Get("Cf-Access-Jwt-Assertion")) != ""
				if !hasCFCred {
					if c, err := r.Cookie("CF_Authorization"); err == nil && strings.TrimSpace(c.Value) != "" {
						hasCFCred = true
					}
				}
				if allowCFAuth && hasCFCred && deps.Auth != nil {
					if !isHTML {
						deps.Auth.Middleware(http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
							next(w2, r2, security.OAuthClientIDFromContext(r2.Context()), security.IsBearerAuthenticated(r2.Context()))
						})).ServeHTTP(w, r)
						return
					}
					authenticated := false
					deps.Auth.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r2 *http.Request) {
						authenticated = true
						next(w, r2, security.OAuthClientIDFromContext(r2.Context()), false)
					})).ServeHTTP(newDiscardResponseWriter(), r)
					if authenticated {
						return
					}
					http.Redirect(w, r, basePath+"/login", http.StatusSeeOther)
					return
				}
				if isHTML {
					http.Redirect(w, r, basePath+"/login", http.StatusSeeOther)
					return
				}
				writeJSONError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			// Non-builtin modes (Cloudflare Access / external OAuth): delegate to configured auth middleware
			// and derive Bearer status from the credential that actually authenticated the request.
			deps.Auth.Middleware(http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
				next(w2, r2, security.OAuthClientIDFromContext(r2.Context()), security.IsBearerAuthenticated(r2.Context()))
			})).ServeHTTP(w, r)
		})
	}

	if useBuiltinLogin {
		mux.HandleFunc(basePath+"/login", func(w http.ResponseWriter, r *http.Request) {
			nonce, err := generateCSPNonce()
			if err != nil {
				http.Error(w, "failed to initialize security nonce", http.StatusInternalServerError)
				return
			}
			setDashboardSecurityHeaders(w, nonce, false)
			switch r.Method {
			case http.MethodGet:
				if _, ok := deps.OAuthServer.VerifyDashboardSessionCookie(r); ok {
					http.Redirect(w, r, basePath, http.StatusSeeOther)
					return
				}
				//Why: Reuse an existing valid CSRF cookie across concurrent login tabs instead of
				// rotating on every GET /tasks/login, preventing one tab from invalidating another.
				csrfTok, err := deps.OAuthServer.EnsureDashboardCSRFCookieWithTTL(w, r, basePath, 0)
				if err != nil {
					http.Error(w, "failed to initialize session", http.StatusInternalServerError)
					return
				}
				renderTasksLogin(w, http.StatusOK, tasksLoginTemplateData{
					TasksPath: basePath,
					CSRFToken: csrfTok,
					CSPNonce:  nonce,
				})
			case http.MethodPost:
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
				if !deps.OAuthServer.VerifyDashboardCSRF(r, csrfTok) {
					newTok, _ := deps.OAuthServer.IssueDashboardCSRFCookie(w, basePath)
					renderTasksLogin(w, http.StatusForbidden, tasksLoginTemplateData{
						TasksPath: basePath,
						ClientID:  clientID,
						CSRFToken: newTok,
						CSPNonce:  nonce,
						Error:     "Invalid or expired session token. Please try again.",
					})
					return
				}
				rateLimited, ok := deps.OAuthServer.VerifyDashboardLogin(r, clientID, password)
				if rateLimited {
					newTok, _ := deps.OAuthServer.IssueDashboardCSRFCookie(w, basePath)
					renderTasksLogin(w, http.StatusTooManyRequests, tasksLoginTemplateData{
						TasksPath: basePath,
						ClientID:  clientID,
						CSRFToken: newTok,
						CSPNonce:  nonce,
						Error:     "Too many failed login attempts. Please wait and try again.",
					})
					return
				}
				if !ok {
					newTok, _ := deps.OAuthServer.IssueDashboardCSRFCookie(w, basePath)
					renderTasksLogin(w, http.StatusUnauthorized, tasksLoginTemplateData{
						TasksPath: basePath,
						ClientID:  clientID,
						CSRFToken: newTok,
						CSPNonce:  nonce,
						Error:     "Invalid client ID or admin password.",
					})
					return
				}
				if err := deps.OAuthServer.IssueDashboardSessionCookie(w, basePath, clientID, tasksDashboardSessionTTL); err != nil {
					http.Error(w, "failed to create session", http.StatusInternalServerError)
					return
				}
				http.Redirect(w, r, basePath, http.StatusSeeOther)
			default:
				w.Header().Set("Allow", "GET, POST")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc(basePath+"/logout", func(w http.ResponseWriter, r *http.Request) {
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
			if !deps.OAuthServer.VerifyDashboardCSRF(r, r.PostFormValue("csrf_token")) {
				http.Error(w, "invalid or missing CSRF token", http.StatusForbidden)
				return
			}
			deps.OAuthServer.RevokeDashboardSessionCookie(r)
			deps.OAuthServer.ClearDashboardSessionCookie(w, basePath)
			http.Redirect(w, r, basePath+"/login", http.StatusSeeOther)
		})
	}

	// Main HTML page
	pageHandler := withTasksAuth(true, func(w http.ResponseWriter, r *http.Request, clientID string, _ bool) {
		if r.URL.Path != basePath && r.URL.Path != basePath+"/" {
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
		if useBuiltinLogin {
			logoutCSRF, err = deps.OAuthServer.EnsureDashboardCSRFCookieWithTTL(w, r, basePath, tasksDashboardSessionTTL)
			if err != nil {
				http.Error(w, "failed to initialize CSRF token", http.StatusInternalServerError)
				return
			}
		}
		setDashboardSecurityHeaders(w, nonce, true)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = tasksDashboardTmpl.Execute(w, tasksPageTemplateData{
			TasksPath:  basePath,
			ClientID:   clientID,
			ShowLogout: useBuiltinLogin,
			CSRFToken:  logoutCSRF,
			CSPNonce:   nonce,
			Retention:  retentionStr,
			Version:    ver,
		})
	})
	mux.Handle(basePath, pageHandler)
	mux.Handle(basePath+"/", pageHandler)

	// JSON API: list tasks
	mux.Handle(basePath+"/api", withTasksAuth(false, func(w http.ResponseWriter, r *http.Request, clientID string, _ bool) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if authz.Enabled() && clientID != "" && !authz.AllowTool(clientID, "bg_task") {
			writeJSONError(w, http.StatusForbidden, "client is not permitted to list background tasks")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		all := deps.Tasks.ListBG()
		visible := make([]task.BGTaskInfo, 0, len(all))
		for _, info := range all {
			if !taskVisibleToClient(authz, clientID, info.Project) {
				continue
			}
			visible = append(visible, info)
		}
		// Sort: running first (newest started first), then finished (newest finished first).
		sort.Slice(visible, func(i, j int) bool {
			iRun := visible[i].Status == task.BGStatusRunning
			jRun := visible[j].Status == task.BGStatusRunning
			if iRun != jRun {
				return iRun
			}
			ti := visible[i].StartedAt
			if !iRun && visible[i].FinishedAt != nil {
				ti = *visible[i].FinishedAt
			}
			tj := visible[j].StartedAt
			if !jRun && visible[j].FinishedAt != nil {
				tj = *visible[j].FinishedAt
			}
			return ti.After(tj)
		})

		canKill := true
		if authz.Enabled() && clientID != "" {
			canKill = authz.AllowTool(clientID, "bg_task") && authz.AllowWrite(clientID)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tasks":         visible,
			"retention":     retentionStr,
			"notifications": configuredNotifications(deps.Config),
			"can_kill":      canKill,
			"server_time":   time.Now().UTC().Format(time.RFC3339),
		})
	}))

	// JSON API: task detail output & kill action
	apiPrefix := basePath + "/api/"
	mux.Handle(apiPrefix, withTasksAuth(false, func(w http.ResponseWriter, r *http.Request, clientID string, isBearerAuth bool) {
		w.Header().Set("Cache-Control", "no-store")
		rest := strings.TrimPrefix(r.URL.Path, apiPrefix)
		rest = strings.Trim(rest, "/")
		if rest == "" {
			writeJSONError(w, http.StatusNotFound, "task id required")
			return
		}
		isKill := false
		taskID := rest
		if strings.HasSuffix(rest, "/kill") {
			isKill = true
			taskID = strings.TrimSuffix(rest, "/kill")
		}
		if taskID == "" || strings.Contains(taskID, "/") {
			writeJSONError(w, http.StatusNotFound, "invalid task path")
			return
		}

		if isKill {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			// Lightweight CSRF guard for all cookie-authenticated (non-Bearer) POSTs,
			// covering both builtin dashboard sessions and Cloudflare Access CF_Authorization cookies.
			if !isBearerAuth && r.Header.Get("X-Requested-With") != "workspace-mcp-ui" {
				writeJSONError(w, http.StatusForbidden, "missing X-Requested-With header")
				return
			}
			if authz.Enabled() && clientID != "" && (!authz.AllowTool(clientID, "bg_task") || !authz.AllowWrite(clientID)) {
				writeJSONError(w, http.StatusForbidden, "client is not permitted to kill background tasks")
				return
			}
			killed, killErr := deps.Tasks.KillBGAuthorized(taskID, func(project string) error {
				if !taskVisibleToClient(authz, clientID, project) {
					return errTasksUIAccessDenied
				}
				return nil
			})
			if killErr != nil {
				//Why: Return uniform 404 for both out-of-scope and nonexistent tasks
				// (matching GET /tasks/api/<id>) so project-restricted write clients
				// cannot probe whether arbitrary sequential task IDs exist.
				if errors.Is(killErr, errTasksUIAccessDenied) || errors.Is(killErr, task.ErrTaskNotFound) {
					writeJSONError(w, http.StatusNotFound, "task not found")
					return
				}
				slog.Warn("tasks_ui: failed to kill background task", "task_id", taskID, "error", killErr)
				writeJSONError(w, http.StatusInternalServerError, "failed to kill task")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"task": killed})
			return
		}

		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if authz.Enabled() && clientID != "" && !authz.AllowTool(clientID, "bg_task") {
			writeJSONError(w, http.StatusForbidden, "client is not permitted to inspect background task output")
			return
		}
		//Why: Authorize owning project BEFORE reading/copying task output and return a
		// uniform 404 for both nonexistent and out-of-scope tasks so project-restricted
		// clients cannot probe whether an arbitrary task ID exists.
		pollRes, err := tailBGAuthorizedFn(deps.Tasks, taskID, tasksOutputMaxBytes, func(project string) error {
			if !taskVisibleToClient(authz, clientID, project) {
				return errTasksUIAccessDenied
			}
			return nil
		})
		if err != nil {
			//Why: Only map missing or unauthorized tasks to 404; surface unexpected
			// backend errors as 500 (matching POST /tasks/api/<id>/kill) instead of masking them.
			if errors.Is(err, errTasksUIAccessDenied) || errors.Is(err, task.ErrTaskNotFound) {
				writeJSONError(w, http.StatusNotFound, "task not found")
				return
			}
			slog.Warn("tasks_ui: failed to read background task output", "task_id", taskID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to read task output")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task":       pollRes.Task,
			"output":     pollRes.Output,
			"session_id": pollRes.Task.SessionID,
			"truncated":  pollRes.Truncated,
		})
	}))
}

func taskVisibleToClient(authz *security.ClientAuthorizer, clientID, projectID string) bool {
	if !authz.Enabled() || clientID == "" {
		return true
	}
	if !authz.HasProjectRestriction(clientID) {
		return true
	}
	if strings.TrimSpace(projectID) == "" {
		return false
	}
	return authz.AllowProject(clientID, projectID)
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
	w.Header().Set("Referrer-Policy", "no-referrer")
	if allowScript {
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'", nonce, nonce))
	} else {
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; img-src 'self'; frame-ancestors 'none'", nonce))
	}
}

type discardResponseWriter struct {
	header http.Header
}

func newDiscardResponseWriter() *discardResponseWriter {
	return &discardResponseWriter{header: make(http.Header)}
}

func (d *discardResponseWriter) Header() http.Header         { return d.header }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardResponseWriter) WriteHeader(_ int)           {}

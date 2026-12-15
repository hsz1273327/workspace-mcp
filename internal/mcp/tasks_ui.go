package mcp

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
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

var tasksLoginTmpl = template.Must(template.New("tasks_login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="icon" type="image/png" sizes="128x128" href="/icon.png">
<link rel="shortcut icon" href="/favicon.ico">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<title>workspace-mcp Tasks — Sign In</title>
<style nonce="{{.CSPNonce}}">
:root{color-scheme:light dark;--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#f8fafc;--muted:#94a3b8;--accent:#3b82f6;--err-bg:#450a0a;--err-text:#fca5a5}
@media(prefers-color-scheme:light){:root{--bg:#f8fafc;--card:#ffffff;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;--accent:#2563eb;--err-bg:#fef2f2;--err-text:#b91c1c}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);padding:16px}
.card{width:100%;max-width:400px;background:var(--card);border:1px solid var(--border);border-radius:12px;padding:24px;box-shadow:0 10px 25px rgba(0,0,0,.15)}
h1{margin:0 0 6px;font-size:1.25rem}p.sub{margin:0 0 20px;color:var(--muted);font-size:.9rem}
label{display:block;font-size:.85rem;font-weight:600;margin:12px 0 6px}
input[type=text],input[type=password]{width:100%;padding:10px 12px;border-radius:8px;border:1px solid var(--border);background:transparent;color:var(--text);font-size:.95rem}
button{width:100%;margin-top:18px;padding:10px 14px;border:0;border-radius:8px;background:var(--accent);color:#fff;font-size:.95rem;font-weight:600;cursor:pointer}
.err{background:var(--err-bg);color:var(--err-text);padding:10px 12px;border-radius:8px;font-size:.85rem;margin-bottom:12px}
</style>
</head>
<body>
<div class="card">
<h1>workspace-mcp Tasks</h1>
<p class="sub">Sign in with your Client ID and admin password to view async background tasks.</p>
{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
<form method="POST" action="{{.TasksPath}}/login" autocomplete="on">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<label for="client_id">Client ID</label>
<input id="client_id" name="client_id" type="text" value="{{.ClientID}}" required autofocus placeholder="e.g. gemini-web or workspace-mcp-client">
<label for="password">Admin Password</label>
<input id="password" name="password" type="password" required>
<button type="submit">Sign In</button>
</form>
</div>
</body>
</html>`))

var tasksDashboardTmpl = template.Must(template.New("tasks_dashboard").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="icon" type="image/png" sizes="128x128" href="/icon.png">
<link rel="shortcut icon" href="/favicon.ico">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<title>workspace-mcp Tasks</title>
<style nonce="{{.CSPNonce}}">
:root{color-scheme:light dark;--bg:#0f172a;--card:#1e293b;--card2:#0b1220;--border:#334155;--text:#f8fafc;--muted:#94a3b8;--accent:#3b82f6;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444}
@media(prefers-color-scheme:light){:root{--bg:#f8fafc;--card:#ffffff;--card2:#f1f5f9;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;--accent:#2563eb;--ok:#16a34a;--warn:#d97706;--bad:#dc2626}}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
header{position:sticky;top:0;z-index:10;background:var(--card);border-bottom:1px solid var(--border);padding:12px 20px;display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.05rem}
.meta{font-size:.82rem;color:var(--muted)}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
button,a.btn{padding:6px 12px;border-radius:8px;border:1px solid var(--border);background:var(--card2);color:var(--text);font-size:.85rem;cursor:pointer;text-decoration:none}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.danger{border-color:var(--bad);color:var(--bad)}
main{max-width:1160px;margin:20px auto;padding:0 16px 40px}
.summary-bar{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:16px;font-size:.85rem;color:var(--muted)}
.pill{display:inline-flex;align-items:center;gap:6px;padding:2px 9px;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--border)}
.st-running{color:#38bdf8;border-color:#0284c7}.st-completed{color:var(--ok);border-color:var(--ok)}.st-failed,.st-killed{color:var(--bad);border-color:var(--bad)}.st-timed_out{color:var(--warn);border-color:var(--warn)}
.task{background:var(--card);border:1px solid var(--border);border-radius:10px;margin-bottom:10px;overflow:hidden}
.task-head{padding:12px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;cursor:pointer}
.task-head:hover{background:var(--card2)}
.task-title{font-weight:600;word-break:break-word}
.task-sub{font-size:.8rem;color:var(--muted);margin-top:3px;display:flex;flex-wrap:wrap;gap:12px}
.task-body{border-top:1px solid var(--border);padding:12px 16px;background:var(--card2);display:none}
.task.open .task-body{display:block}
.task-actions{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center}
pre{margin:0;padding:12px;border-radius:8px;background:var(--bg);border:1px solid var(--border);overflow:auto;max-height:460px;font-size:.82rem;line-height:1.45;white-space:pre-wrap;word-break:break-word}
.empty{text-align:center;padding:48px 16px;color:var(--muted);border:1px dashed var(--border);border-radius:12px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85em}
.logout-form{margin:0}.hidden{display:none}
</style>
</head>
<body>
<header>
  <div>
    <div class="brand">workspace-mcp Tasks <span class="meta">({{.Version}})</span></div>
    <div class="meta">{{if .ClientID}}Client: <code>{{.ClientID}}</code> · {{end}}Retention: <code>{{.Retention}}</code> · <span id="poll-state">Auto-refresh</span></div>
  </div>
  <div class="controls">
    <button id="btn-notify" type="button">Enable Browser Alerts</button>
    <button id="btn-refresh" class="primary" type="button">Refresh</button>
    {{if .ShowLogout}}
    <form method="POST" action="{{.TasksPath}}/logout" class="logout-form"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><button type="submit">Sign Out</button></form>
    {{end}}
  </div>
</header>
<main>
  <div class="summary-bar" id="summary-bar">Loading tasks...</div>
  <div id="task-list"></div>
</main>
<script nonce="{{.CSPNonce}}">
(function(){
  const basePath = {{.TasksPath}};
  const listEl = document.getElementById('task-list');
  const summaryEl = document.getElementById('summary-bar');
  const pollEl = document.getElementById('poll-state');
  const notifyBtn = document.getElementById('btn-notify');
  const openIds = new Set();
  const prevStatus = new Map();
  let alertsEnabled = false;
  let timer = null;

  function updateNotifyBtn() {
    if (!('Notification' in window)) {
      notifyBtn.textContent = 'Alerts Unsupported';
      notifyBtn.disabled = true;
      return;
    }
    if (alertsEnabled && Notification.permission === 'granted') {
      notifyBtn.textContent = 'Browser Alerts: ON';
    } else {
      notifyBtn.textContent = 'Enable Browser Alerts';
    }
  }
  notifyBtn.addEventListener('click', async () => {
    if (!('Notification' in window)) return;
    if (Notification.permission === 'default') {
      const p = await Notification.requestPermission();
      alertsEnabled = (p === 'granted');
    } else if (Notification.permission === 'granted') {
      alertsEnabled = !alertsEnabled;
    } else {
      alert('Browser notifications are blocked for this site.');
    }
    updateNotifyBtn();
  });
  updateNotifyBtn();

  function esc(s) {
    return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }
  function fmtDur(startStr, endStr) {
    const s = new Date(startStr).getTime();
    const e = endStr ? new Date(endStr).getTime() : Date.now();
    if (isNaN(s) || isNaN(e) || e < s) return '-';
    const sec = Math.floor((e - s) / 1000);
    if (sec < 60) return sec + 's';
    const min = Math.floor(sec / 60);
    if (min < 60) return min + 'm ' + (sec % 60) + 's';
    return Math.floor(min / 60) + 'h ' + (min % 60) + 'm';
  }
  function fmtTime(s) {
    if (!s) return '-';
    const d = new Date(s);
    return isNaN(d.getTime()) ? s : d.toLocaleString();
  }

  async function loadDetail(id, container) {
    const pre = container.querySelector('pre');
    const sessBtn = container.querySelector('.btn-copy-sess');
    pre.textContent = 'Loading output...';
    try {
      const r = await fetch(basePath + '/api/' + encodeURIComponent(id), {credentials: 'same-origin'});
      if (r.status === 401) { window.location.href = basePath + '/login'; return; }
      const d = await r.json();
      if (!r.ok) { pre.textContent = 'Error: ' + (d.error || r.status); return; }
      pre.textContent = d.output || '(no output yet)';
      if (d.session_id && sessBtn) {
        sessBtn.classList.remove('hidden');
        sessBtn.dataset.sess = d.session_id;
        sessBtn.textContent = 'Copy Session ID (' + d.session_id + ')';
      }
    } catch (err) {
      pre.textContent = 'Failed to fetch output: ' + err;
    }
  }

  async function killTask(id) {
    if (!confirm('Kill running task ' + id + '?')) return;
    const r = await fetch(basePath + '/api/' + encodeURIComponent(id) + '/kill', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {'X-Requested-With': 'workspace-mcp-ui'}
    });
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      alert('Kill failed: ' + (d.error || r.status));
    }
    fetchTasks();
  }

  function render(data) {
    const tasks = data.tasks || [];
    const canKill = !!data.can_kill;
    let running = 0;
    for (const t of tasks) {
      if (t.status === 'running') running++;
      const prev = prevStatus.get(t.id);
      if (alertsEnabled && Notification.permission === 'granted' && prev === 'running' && t.status !== 'running') {
        new Notification('workspace-mcp task ' + t.status, {
          body: (t.command || t.id) + (t.project ? ' [' + t.project + ']' : '')
        });
      }
      prevStatus.set(t.id, t.status);
    }

    const notifText = (data.notifications && data.notifications.length) ? data.notifications.join(', ') : 'none (manual/dashboard)';
    summaryEl.innerHTML = '<span><strong>' + running + '</strong> running</span>'
      + '<span><strong>' + tasks.length + '</strong> total retained</span>'
      + '<span>Push channels: <code>' + esc(notifText) + '</code></span>'
      + '<span>Updated: ' + fmtTime(data.server_time) + '</span>';

    if (tasks.length === 0) {
      listEl.innerHTML = '<div class="empty">No background tasks recorded within the retention window.</div>';
    } else {
      listEl.innerHTML = '';
      for (const t of tasks) {
        const card = document.createElement('div');
        card.className = 'task' + (openIds.has(t.id) ? ' open' : '');
        const head = document.createElement('div');
        head.className = 'task-head';
        head.innerHTML = '<div><div class="task-title">' + esc(t.command || t.id) + '</div>'
          + '<div class="task-sub"><span>ID: <code>' + esc(t.id) + '</code></span>'
          + (t.project ? '<span>Project: <code>' + esc(t.project) + '</code></span>' : '')
          + '<span>Duration: ' + esc(fmtDur(t.started_at, t.finished_at)) + '</span>'
          + '<span>Started: ' + esc(fmtTime(t.started_at)) + '</span>'
          + (t.finished_at ? '<span>Finished: ' + esc(fmtTime(t.finished_at)) + '</span>' : '')
          + '</div></div>'
          + '<span class="pill st-' + esc(t.status) + '">' + esc(t.status) + (t.status !== 'running' ? ' (exit ' + t.exit_code + ')' : '') + '</span>';

        const body = document.createElement('div');
        body.className = 'task-body';
        body.innerHTML = '<div class="task-actions">'
          + '<button type="button" class="btn-copy-id">Copy Task ID</button>'
          + '<button type="button" class="btn-copy-sess hidden"></button>'
          + '<button type="button" class="btn-reload-out">Reload Output</button>'
          + ((canKill && t.status === 'running') ? '<button type="button" class="danger btn-kill">Kill Task</button>' : '')
          + '</div><pre></pre>';

        head.addEventListener('click', () => {
          const isOpen = card.classList.toggle('open');
          if (isOpen) { openIds.add(t.id); loadDetail(t.id, body); }
          else { openIds.delete(t.id); }
        });
        body.querySelector('.btn-copy-id').addEventListener('click', () => navigator.clipboard && navigator.clipboard.writeText(t.id));
        const sessBtn = body.querySelector('.btn-copy-sess');
        sessBtn.addEventListener('click', () => navigator.clipboard && sessBtn.dataset.sess && navigator.clipboard.writeText(sessBtn.dataset.sess));
        body.querySelector('.btn-reload-out').addEventListener('click', () => loadDetail(t.id, body));
        const killBtn = body.querySelector('.btn-kill');
        if (killBtn) killBtn.addEventListener('click', () => killTask(t.id));

        card.appendChild(head);
        card.appendChild(body);
        listEl.appendChild(card);
        if (openIds.has(t.id)) { loadDetail(t.id, body); }
      }
    }

    const nextMs = running > 0 ? 5000 : 30000;
    pollEl.textContent = 'Auto-refresh: ' + (nextMs / 1000) + 's';
    clearTimeout(timer);
    timer = setTimeout(fetchTasks, nextMs);
  }

  async function fetchTasks() {
    try {
      const r = await fetch(basePath + '/api', {credentials: 'same-origin'});
      if (r.status === 401) { window.location.href = basePath + '/login'; return; }
      if (!r.ok) { summaryEl.textContent = 'Failed to load tasks (HTTP ' + r.status + ')'; return; }
      render(await r.json());
    } catch (err) {
      summaryEl.textContent = 'Network error: ' + err;
      clearTimeout(timer);
      timer = setTimeout(fetchTasks, 10000);
    }
  }

  document.getElementById('btn-refresh').addEventListener('click', fetchTasks);
  fetchTasks();
})();
</script>
</body>
</html>`))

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

	// Authenticate helper: returns (clientID, authenticated).
	// Supports builtin signed session cookie first; otherwise falls back to deps.Auth middleware.
	withTasksAuth := func(isHTML bool, next func(http.ResponseWriter, *http.Request, string)) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if deps.Config.Auth.LocalDevBypass {
				next(w, r, "")
				return
			}
			if useBuiltinLogin {
				if cid, ok := deps.OAuthServer.VerifyDashboardSessionCookie(r); ok {
					next(w, r, cid)
					return
				}
				// Also allow Bearer token on JSON API endpoints (e.g. curl/scripts).
				if !isHTML && strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ") {
					deps.Auth.Middleware(http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
						next(w2, r2, security.OAuthClientIDFromContext(r2.Context()))
					})).ServeHTTP(w, r)
					return
				}
				if isHTML {
					http.Redirect(w, r, basePath+"/login", http.StatusSeeOther)
					return
				}
				writeJSONError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			// Non-builtin modes (Cloudflare Access / external OAuth): delegate to configured auth middleware.
			deps.Auth.Middleware(http.HandlerFunc(func(w2 http.ResponseWriter, r2 *http.Request) {
				next(w2, r2, security.OAuthClientIDFromContext(r2.Context()))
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
				csrfTok, err := deps.OAuthServer.IssueDashboardCSRFCookie(w, basePath)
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
	pageHandler := withTasksAuth(true, func(w http.ResponseWriter, r *http.Request, clientID string) {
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
			logoutCSRF, err = deps.OAuthServer.IssueDashboardCSRFCookieWithTTL(w, basePath, tasksDashboardSessionTTL)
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
	mux.Handle(basePath+"/api", withTasksAuth(false, func(w http.ResponseWriter, r *http.Request, clientID string) {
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
	mux.Handle(apiPrefix, withTasksAuth(false, func(w http.ResponseWriter, r *http.Request, clientID string) {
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
			if r.Header.Get("X-Requested-With") != "workspace-mcp-ui" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ") {
				writeJSONError(w, http.StatusForbidden, "missing X-Requested-With header")
				return
			}
			if authz.Enabled() && clientID != "" && (!authz.AllowTool(clientID, "bg_task") || !authz.AllowWrite(clientID)) {
				writeJSONError(w, http.StatusForbidden, "client is not permitted to kill background tasks")
				return
			}
			// Verify task exists and is visible to this client without copying full output.
			pollRes, err := deps.Tasks.TailBG(taskID, 1)
			if err != nil {
				writeJSONError(w, http.StatusNotFound, err.Error())
				return
			}
			if !taskVisibleToClient(authz, clientID, pollRes.Task.Project) {
				writeJSONError(w, http.StatusForbidden, "access denied for task project")
				return
			}
			killed, killErr := deps.Tasks.KillBG(taskID)
			if killErr != nil {
				writeJSONError(w, http.StatusInternalServerError, killErr.Error())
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
		// Verify task exists and is visible to this client.
		pollRes, err := deps.Tasks.TailBG(taskID, tasksOutputMaxBytes)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		if !taskVisibleToClient(authz, clientID, pollRes.Task.Project) {
			writeJSONError(w, http.StatusForbidden, "access denied for task project")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task":       pollRes.Task,
			"output":     pollRes.Output,
			"session_id": extractSessionIDFromSummary(pollRes.Output),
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

func extractSessionIDFromSummary(output string) string {
	const prefix = "Session ID: "
	idx := strings.LastIndex(output, prefix)
	if idx < 0 {
		return ""
	}
	rest := output[idx+len(prefix):]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	return strings.TrimSpace(rest)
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

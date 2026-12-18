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
:root{color-scheme:light dark;--bg:#0b1120;--surface:#111827;--input:#0f172a;--border:#1f2937;--border-focus:#38bdf8;--text:#f1f5f9;--muted:#94a3b8;--accent:#2563eb;--accent-hover:#1d4ed8;--err-bg:rgba(239,68,68,.12);--err-border:rgba(239,68,68,.35);--err-text:#fca5a5;--shadow:0 20px 50px rgba(0,0,0,.45)}
@media(prefers-color-scheme:light){:root{--bg:#f1f5f9;--surface:#ffffff;--input:#f8fafc;--border:#e2e8f0;--border-focus:#2563eb;--text:#0f172a;--muted:#64748b;--accent:#2563eb;--accent-hover:#1d4ed8;--err-bg:#fef2f2;--err-border:#fecaca;--err-text:#b91c1c;--shadow:0 16px 40px rgba(15,23,42,.08)}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;background:var(--bg);color:var(--text);padding:20px;-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:410px;background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:28px;box-shadow:var(--shadow)}
.brand-row{display:flex;align-items:center;gap:12px;margin-bottom:10px}
.brand-icon{width:34px;height:34px;border-radius:8px;flex-shrink:0}
h1{margin:0;font-size:1.2rem;font-weight:700;letter-spacing:-.01em}
p.sub{margin:0 0 22px;color:var(--muted);font-size:.88rem;line-height:1.5}
label{display:block;font-size:.82rem;font-weight:600;margin:14px 0 6px;color:var(--text)}
input[type=text],input[type=password]{width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:var(--input);color:var(--text);font-size:.93rem;transition:border-color .15s,box-shadow .15s;outline:none}
input[type=text]:focus,input[type=password]:focus{border-color:var(--border-focus);box-shadow:0 0 0 3px rgba(59,130,246,.18)}
button{width:100%;margin-top:20px;padding:11px 16px;border:0;border-radius:10px;background:var(--accent);color:#fff;font-size:.93rem;font-weight:600;cursor:pointer;transition:background .15s}
button:hover{background:var(--accent-hover)}
.err{background:var(--err-bg);border:1px solid var(--err-border);color:var(--err-text);padding:10px 12px;border-radius:10px;font-size:.84rem;margin-bottom:14px;line-height:1.45}
</style>
</head>
<body>
<div class="card">
<div class="brand-row">
<img src="/icon.svg" alt="" class="brand-icon">
<h1>workspace-mcp Tasks</h1>
</div>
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
:root{
  color-scheme:dark;
  --bg:#0b1120;--surface:#111827;--surface-hover:#182235;--surface-subtle:#0d1526;
  --border:#1e293b;--border-strong:#334155;--text:#f1f5f9;--text-soft:#cbd5e1;--muted:#94a3b8;
  --accent:#3b82f6;--accent-hover:#2563eb;--accent-bg:rgba(59,130,246,.14);
  --run:#38bdf8;--run-bg:rgba(56,189,248,.12);--run-border:rgba(56,189,248,.35);
  --ok:#22c55e;--ok-bg:rgba(34,197,94,.12);--ok-border:rgba(34,197,94,.35);
  --warn:#f59e0b;--warn-bg:rgba(245,158,11,.12);--warn-border:rgba(245,158,11,.35);
  --bad:#f87171;--bad-bg:rgba(248,113,113,.12);--bad-border:rgba(248,113,113,.35);
  --term-bg:#060a14;--term-text:#e2e8f0;--term-border:#1e293b;
  --shadow:0 1px 2px rgba(0,0,0,.35);
}
@media(prefers-color-scheme:light){
  :root:not([data-theme="dark"]){
    color-scheme:light;
    --bg:#f4f6fa;--surface:#ffffff;--surface-hover:#f8fafc;--surface-subtle:#f1f5f9;
    --border:#e2e8f0;--border-strong:#cbd5e1;--text:#0f172a;--text-soft:#334155;--muted:#64748b;
    --accent:#2563eb;--accent-hover:#1d4ed8;--accent-bg:rgba(37,99,235,.09);
    --run:#0284c7;--run-bg:#e0f2fe;--run-border:#7dd3fc;
    --ok:#15803d;--ok-bg:#dcfce7;--ok-border:#86efac;
    --warn:#b45309;--warn-bg:#fef3c7;--warn-border:#fcd34d;
    --bad:#dc2626;--bad-bg:#fee2e2;--bad-border:#fca5a5;
    --term-bg:#0f172a;--term-text:#e2e8f0;--term-border:#1e293b;
    --shadow:0 1px 3px rgba(15,23,42,.06);
  }
}
:root[data-theme="light"]{
  color-scheme:light;
  --bg:#f4f6fa;--surface:#ffffff;--surface-hover:#f8fafc;--surface-subtle:#f1f5f9;
  --border:#e2e8f0;--border-strong:#cbd5e1;--text:#0f172a;--text-soft:#334155;--muted:#64748b;
  --accent:#2563eb;--accent-hover:#1d4ed8;--accent-bg:rgba(37,99,235,.09);
  --run:#0284c7;--run-bg:#e0f2fe;--run-border:#7dd3fc;
  --ok:#15803d;--ok-bg:#dcfce7;--ok-border:#86efac;
  --warn:#b45309;--warn-bg:#fef3c7;--warn-border:#fcd34d;
  --bad:#dc2626;--bad-bg:#fee2e2;--bad-border:#fca5a5;
  --term-bg:#0f172a;--term-text:#e2e8f0;--term-border:#1e293b;
  --shadow:0 1px 3px rgba(15,23,42,.06);
}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased;line-height:1.45}
code,pre{font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace}

header{position:sticky;top:0;z-index:20;background:var(--surface);border-bottom:1px solid var(--border);backdrop-filter:blur(8px)}
.header-inner{max-width:1240px;margin:0 auto;padding:12px 20px;display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
.brand-group{display:flex;align-items:center;gap:12px;min-width:0}
.brand-icon{width:30px;height:30px;border-radius:7px;flex-shrink:0}
.brand-title-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.brand-name{font-weight:700;font-size:1rem;letter-spacing:-.01em}
.ver-badge{font-size:.72rem;font-weight:600;padding:2px 7px;border-radius:999px;background:var(--surface-subtle);border:1px solid var(--border);color:var(--muted)}
.header-meta{font-size:.78rem;color:var(--muted);display:flex;flex-wrap:wrap;gap:6px 12px;margin-top:2px;align-items:center}
.header-meta code{color:var(--text-soft);font-size:.82em}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center}

button,select,input[type=search]{font-family:inherit;font-size:.83rem;border-radius:8px;border:1px solid var(--border);background:var(--surface);color:var(--text);transition:background .15s,border-color .15s,color .15s}
button{padding:6px 12px;cursor:pointer;font-weight:500;display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
button:hover:not(:disabled){background:var(--surface-hover);border-color:var(--border-strong)}
button:disabled{opacity:.5;cursor:not-allowed}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover:not(:disabled){background:var(--accent-hover);border-color:var(--accent-hover)}
button.danger{border-color:var(--bad-border);color:var(--bad);background:var(--bad-bg)}
button.danger:hover:not(:disabled){border-color:var(--bad)}
button.ghost{background:transparent;border-color:transparent;color:var(--muted);padding:5px 8px}
button.ghost:hover:not(:disabled){background:var(--surface-subtle);color:var(--text);border-color:transparent}
button.active-toggle{border-color:var(--accent);background:var(--accent-bg);color:var(--accent)}
button.btn-sm{padding:4px 9px;font-size:.77rem;border-radius:6px}

main{max-width:1240px;margin:20px auto;padding:0 20px 56px}

.alert-banner{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 14px;border-radius:10px;background:var(--bad-bg);border:1px solid var(--bad-border);color:var(--bad);font-size:.85rem;margin-bottom:16px}
.alert-msg{font-weight:500;word-break:break-word}

.kpi-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;margin-bottom:16px}
@media(max-width:760px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
.kpi-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px 14px;text-align:left;cursor:pointer;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:4px;width:100%}
.kpi-card:hover{border-color:var(--border-strong);background:var(--surface-hover)}
.kpi-card.active{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent-bg)}
.kpi-label{font-size:.75rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;display:flex;align-items:center;gap:6px}
.kpi-val{font-size:1.5rem;font-weight:700;letter-spacing:-.02em;color:var(--text);line-height:1.15}
.kpi-running .kpi-val{color:var(--run)}
.kpi-completed .kpi-val{color:var(--ok)}
.kpi-failed .kpi-val{color:var(--bad)}
.kpi-timed_out .kpi-val{color:var(--warn)}

.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:14px;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:10px 12px;box-shadow:var(--shadow)}
.toolbar-left{display:flex;flex-wrap:wrap;gap:8px;align-items:center;flex:1;min-width:240px}
.toolbar-right{display:flex;flex-wrap:wrap;gap:10px;align-items:center;font-size:.78rem;color:var(--muted)}
.search-input{flex:1;min-width:200px;max-width:380px;padding:7px 11px;background:var(--surface-subtle);outline:none}
.search-input:focus{border-color:var(--accent)}
.project-select{padding:7px 10px;background:var(--surface-subtle);max-width:260px;outline:none}
.project-select:focus{border-color:var(--accent)}

.task-list{display:flex;flex-direction:column;gap:8px}
.task{background:var(--surface);border:1px solid var(--border);border-left:3px solid var(--border-strong);border-radius:11px;overflow:hidden;box-shadow:var(--shadow);transition:border-color .15s}
.task.accent-running{border-left-color:var(--run)}
.task.accent-completed{border-left-color:var(--ok)}
.task.accent-failed,.task.accent-killed{border-left-color:var(--bad)}
.task.accent-timed_out{border-left-color:var(--warn)}
.task-head{padding:12px 16px;display:flex;gap:12px;align-items:center;justify-content:space-between;cursor:pointer;user-select:none}
.task-head:hover{background:var(--surface-hover)}
.task-main{min-width:0;flex:1}
.task-title-row{display:flex;align-items:center;gap:8px;min-width:0}
.kind-badge{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.03em;padding:2px 7px;border-radius:5px;background:var(--surface-subtle);border:1px solid var(--border);color:var(--text-soft);flex-shrink:0}
.kind-review{color:#a78bfa;border-color:rgba(167,139,250,.35);background:rgba(167,139,250,.1)}
.kind-subagent{color:#38bdf8;border-color:rgba(56,189,248,.35);background:rgba(56,189,248,.1)}
.kind-clone{color:#2dd4bf;border-color:rgba(45,212,191,.35);background:rgba(45,212,191,.1)}
.kind-devcontainer{color:#fbbf24;border-color:rgba(251,191,36,.35);background:rgba(251,191,36,.1)}
.task-title{font-weight:600;font-size:.92rem;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.task-sub{font-size:.78rem;color:var(--muted);margin-top:5px;display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center}
.meta-chip{display:inline-flex;align-items:center;gap:4px}
.meta-chip code{font-size:.82em;color:var(--text-soft);background:var(--surface-subtle);padding:1px 5px;border-radius:4px}
.task-right{display:flex;align-items:center;gap:10px;flex-shrink:0}
.chevron{color:var(--muted);font-size:.75rem;transition:transform .15s;display:inline-block}
.task.open .chevron{transform:rotate(90deg)}

.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:.75rem;font-weight:600;border:1px solid var(--border);white-space:nowrap}
.st-running{color:var(--run);background:var(--run-bg);border-color:var(--run-border)}
.st-completed{color:var(--ok);background:var(--ok-bg);border-color:var(--ok-border)}
.st-failed,.st-killed{color:var(--bad);background:var(--bad-bg);border-color:var(--bad-border)}
.st-timed_out{color:var(--warn);background:var(--warn-bg);border-color:var(--warn-border)}

.dot{width:7px;height:7px;border-radius:50%;display:inline-block;background:currentColor}
.dot-pulse{animation:pulse 1.6s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.4;transform:scale(.82)}}

.task-body{border-top:1px solid var(--border);padding:14px 16px;background:var(--surface-subtle);display:none}
.task.open .task-body{display:block}
.section-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
.section-label{font-size:.74rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);display:inline-flex;align-items:center;gap:6px}
.trunc-badge{font-size:.7rem;font-weight:600;text-transform:none;letter-spacing:0;padding:1px 6px;border-radius:4px;background:var(--warn-bg);color:var(--warn);border:1px solid var(--warn-border)}
.task-actions{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.cmd-pre{margin:0 0 14px;padding:10px 12px;border-radius:8px;background:var(--surface);border:1px solid var(--border);color:var(--text-soft);overflow:auto;max-height:140px;font-size:.8rem;line-height:1.45;white-space:pre-wrap;word-break:break-word}
.out-pre{margin:0;padding:12px 14px;border-radius:8px;background:var(--term-bg);border:1px solid var(--term-border);color:var(--term-text);overflow:auto;max-height:480px;font-size:.8rem;line-height:1.5;white-space:pre-wrap;word-break:break-word}
.out-pre.nowrap{white-space:pre;word-break:normal}

.empty{text-align:center;padding:52px 20px;color:var(--muted);background:var(--surface);border:1px dashed var(--border-strong);border-radius:12px;font-size:.9rem}
.logout-form{margin:0}
.hidden{display:none!important}
@media(max-width:640px){
  .header-inner{padding:10px 14px}
  main{padding:0 12px 40px}
  .task-head{flex-direction:column;align-items:flex-start}
  .task-right{width:100%;justify-content:space-between}
}
</style>
</head>
<body>
<header>
  <div class="header-inner">
    <div class="brand-group">
      <img src="/icon.svg" alt="" class="brand-icon">
      <div>
        <div class="brand-title-row">
          <span class="brand-name">workspace-mcp Tasks</span>
          <span class="ver-badge">{{.Version}}</span>
        </div>
        <div class="header-meta">
          {{if .ClientID}}<span>Client: <code>{{.ClientID}}</code></span>{{end}}
          <span>Retention: <code>{{.Retention}}</code></span>
          <span id="notif-channels">Push: <code>...</code></span>
          <span id="poll-state">Auto-refresh</span>
        </div>
      </div>
    </div>
    <div class="controls">
      <button id="btn-theme" type="button" title="Cycle theme (Auto / Dark / Light)">Theme: Auto</button>
      <button id="btn-pause" type="button">Pause</button>
      <button id="btn-notify" type="button">Browser Alerts</button>
      <button id="btn-refresh" class="primary" type="button">Refresh</button>
      {{if .ShowLogout}}
      <form method="POST" action="{{.TasksPath}}/logout" class="logout-form"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><button type="submit">Sign Out</button></form>
      {{end}}
    </div>
  </div>
</header>
<main>
  <div id="error-banner" class="alert-banner hidden" role="alert">
    <span id="error-msg" class="alert-msg"></span>
    <button id="btn-retry" type="button" class="btn-sm">Retry</button>
  </div>
  <section class="kpi-grid" id="kpi-grid" aria-label="Task summary">
    <button type="button" class="kpi-card active" data-filter="all">
      <span class="kpi-label">All Retained</span>
      <span class="kpi-val" id="kpi-all">-</span>
    </button>
    <button type="button" class="kpi-card kpi-running" data-filter="running">
      <span class="kpi-label"><span class="dot"></span>Running</span>
      <span class="kpi-val" id="kpi-running">-</span>
    </button>
    <button type="button" class="kpi-card kpi-completed" data-filter="completed">
      <span class="kpi-label">Completed</span>
      <span class="kpi-val" id="kpi-completed">-</span>
    </button>
    <button type="button" class="kpi-card kpi-failed" data-filter="failed">
      <span class="kpi-label">Failed / Killed</span>
      <span class="kpi-val" id="kpi-failed">-</span>
    </button>
    <button type="button" class="kpi-card kpi-timed_out" data-filter="timed_out">
      <span class="kpi-label">Timed Out</span>
      <span class="kpi-val" id="kpi-timed_out">-</span>
    </button>
  </section>
  <section class="toolbar" aria-label="Filters">
    <div class="toolbar-left">
      <input id="search-input" class="search-input" type="search" placeholder="Search by ID, command, or project..." autocomplete="off">
      <select id="project-filter" class="project-select" aria-label="Filter by project">
        <option value="">All projects</option>
      </select>
      <button id="btn-clear-filters" type="button" class="ghost hidden">Clear filters</button>
    </div>
    <div class="toolbar-right">
      <span id="filter-count">Loading...</span>
      <span id="updated-at"></span>
    </div>
  </section>
  <div id="task-list" class="task-list"></div>
</main>
<script nonce="{{.CSPNonce}}">
(function(){
  const basePath = {{.TasksPath}};
  const listEl = document.getElementById('task-list');
  const pollEl = document.getElementById('poll-state');
  const notifEl = document.getElementById('notif-channels');
  const errBanner = document.getElementById('error-banner');
  const errMsgEl = document.getElementById('error-msg');
  const notifyBtn = document.getElementById('btn-notify');
  const pauseBtn = document.getElementById('btn-pause');
  const themeBtn = document.getElementById('btn-theme');
  const searchInput = document.getElementById('search-input');
  const projectSelect = document.getElementById('project-filter');
  const clearFiltersBtn = document.getElementById('btn-clear-filters');
  const filterCountEl = document.getElementById('filter-count');
  const updatedAtEl = document.getElementById('updated-at');
  const kpiCards = Array.from(document.querySelectorAll('.kpi-card'));

  const openIds = new Set();
  const detailCache = new Map();
  const prevStatus = new Map();
  let alertsEnabled = false;
  let paused = false;
  let timer = null;
  let lastData = null;
  let statusFilter = 'all';
  let projectFilter = '';
  let searchQuery = '';

  const themes = ['auto', 'dark', 'light'];
  let themeIdx = 0;
  try {
    const saved = localStorage.getItem('workspace_mcp_tasks_theme');
    const idx = themes.indexOf(saved);
    if (idx >= 0) themeIdx = idx;
  } catch (_) {}
  function applyTheme() {
    const mode = themes[themeIdx];
    if (mode === 'auto') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', mode);
    }
    themeBtn.textContent = 'Theme: ' + mode.charAt(0).toUpperCase() + mode.slice(1);
  }
  themeBtn.addEventListener('click', () => {
    themeIdx = (themeIdx + 1) % themes.length;
    try { localStorage.setItem('workspace_mcp_tasks_theme', themes[themeIdx]); } catch (_) {}
    applyTheme();
  });
  applyTheme();

  function updateNotifyBtn() {
    if (!('Notification' in window)) {
      notifyBtn.textContent = 'Alerts Unsupported';
      notifyBtn.disabled = true;
      return;
    }
    if (alertsEnabled && Notification.permission === 'granted') {
      notifyBtn.textContent = 'Alerts: ON';
      notifyBtn.classList.add('active-toggle');
    } else {
      notifyBtn.textContent = 'Browser Alerts';
      notifyBtn.classList.remove('active-toggle');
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

  pauseBtn.addEventListener('click', () => {
    paused = !paused;
    pauseBtn.textContent = paused ? 'Resume' : 'Pause';
    pauseBtn.classList.toggle('active-toggle', paused);
    if (paused) {
      clearTimeout(timer);
      pollEl.textContent = 'Auto-refresh: paused';
    } else {
      fetchTasks();
    }
  });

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
  function fmtRelTime(s) {
    if (!s) return '-';
    const d = new Date(s).getTime();
    if (isNaN(d)) return s;
    const diff = Math.max(0, Math.floor((Date.now() - d) / 1000));
    if (diff < 60) return diff + 's ago';
    if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
    if (diff < 86400) return Math.floor(diff / 3600) + 'h ago';
    return Math.floor(diff / 86400) + 'd ago';
  }
  function shortProject(proj) {
    if (!proj) return '';
    const parts = proj.split('/');
    return parts.length >= 2 ? parts.slice(-2).join('/') : proj;
  }
  function detectKind(t) {
    const id = String(t.id || '').toLowerCase();
    const cmd = String(t.command || '').toLowerCase();
    if (id.startsWith('rev-') || cmd.startsWith('review_code')) return {label: 'Review', cls: 'kind-review'};
    if (id.startsWith('sub-') || cmd.startsWith('dispatch_subagent')) return {label: 'Subagent', cls: 'kind-subagent'};
    if (cmd.startsWith('clone_repo')) return {label: 'Clone', cls: 'kind-clone'};
    if (cmd.startsWith('devcontainer')) return {label: 'DevContainer', cls: 'kind-devcontainer'};
    return {label: 'Shell', cls: 'kind-shell'};
  }
  function deriveTitle(t) {
    const raw = String(t.command || t.id || '').trim();
    if (!raw) return t.id || 'Task';
    const lines = raw.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    for (const line of lines) {
      if (line.startsWith('#')) continue;
      if (/^set\s+-[a-zA-Z]+(\s+pipefail)?$/.test(line)) continue;
      return line.replace(/\s+/g, ' ');
    }
    return raw.replace(/\s+/g, ' ');
  }
  function flashCopied(btn, origLabel) {
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = origLabel; }, 1200);
  }
  function copyText(text, btn) {
    if (!navigator.clipboard || !text) return;
    const orig = btn.textContent;
    navigator.clipboard.writeText(text).then(() => flashCopied(btn, orig)).catch(() => {});
  }

  function showError(msg) {
    errMsgEl.textContent = msg;
    errBanner.classList.remove('hidden');
  }
  function clearError() {
    errBanner.classList.add('hidden');
    errMsgEl.textContent = '';
  }

  async function loadDetail(id, container) {
    const pre = container.querySelector('.out-pre');
    const sessBtn = container.querySelector('.btn-copy-sess');
    const truncBadge = container.querySelector('.trunc-badge');
    if (!detailCache.has(id)) {
      pre.textContent = 'Loading output...';
    }
    try {
      const r = await fetch(basePath + '/api/' + encodeURIComponent(id), {credentials: 'same-origin'});
      if (r.status === 401) { window.location.href = basePath + '/login'; return; }
      const d = await r.json();
      if (!r.ok) { pre.textContent = 'Error: ' + (d.error || r.status); return; }
      detailCache.set(id, d);
      applyDetailToDom(d, pre, sessBtn, truncBadge);
    } catch (err) {
      pre.textContent = 'Failed to fetch output: ' + err;
    }
  }
  function applyDetailToDom(d, pre, sessBtn, truncBadge) {
    pre.textContent = d.output || '(no output yet)';
    if (truncBadge) truncBadge.classList.toggle('hidden', !d.truncated);
    if (d.session_id && sessBtn) {
      sessBtn.classList.remove('hidden');
      sessBtn.dataset.sess = d.session_id;
      sessBtn.textContent = 'Copy Session (' + d.session_id.slice(0, 12) + ')';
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

  function matchesFilter(t) {
    if (statusFilter === 'running' && t.status !== 'running') return false;
    if (statusFilter === 'completed' && t.status !== 'completed') return false;
    if (statusFilter === 'failed' && t.status !== 'failed' && t.status !== 'killed') return false;
    if (statusFilter === 'timed_out' && t.status !== 'timed_out') return false;
    if (projectFilter && t.project !== projectFilter) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const hay = (String(t.id || '') + ' ' + String(t.command || '') + ' ' + String(t.project || '')).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function renderList() {
    if (!lastData) return;
    const data = lastData;
    const allTasks = data.tasks || [];
    const canKill = !!data.can_kill;
    const filtered = allTasks.filter(matchesFilter);

    const hasActiveFilter = statusFilter !== 'all' || projectFilter !== '' || searchQuery !== '';
    clearFiltersBtn.classList.toggle('hidden', !hasActiveFilter);
    filterCountEl.textContent = hasActiveFilter
      ? ('Showing ' + filtered.length + ' of ' + allTasks.length + ' tasks')
      : (allTasks.length + (allTasks.length === 1 ? ' task' : ' tasks'));

    if (allTasks.length === 0) {
      listEl.innerHTML = '<div class="empty">No background tasks recorded within the retention window.</div>';
      return;
    }
    if (filtered.length === 0) {
      listEl.innerHTML = '<div class="empty">No tasks match the current filter criteria.</div>';
      return;
    }

    listEl.innerHTML = '';
    for (const t of filtered) {
      const kind = detectKind(t);
      const isRunning = t.status === 'running';
      const isOpen = openIds.has(t.id);
      const card = document.createElement('article');
      card.className = 'task accent-' + esc(t.status) + (isOpen ? ' open' : '');

      const head = document.createElement('div');
      head.className = 'task-head';
      const statusLabel = isRunning
        ? '<span class="dot dot-pulse"></span>running'
        : esc(t.status) + ' · exit ' + esc(t.exit_code);

      head.innerHTML = '<div class="task-main">'
        + '<div class="task-title-row">'
        + '<span class="kind-badge ' + kind.cls + '">' + esc(kind.label) + '</span>'
        + '<span class="task-title" title="' + esc(deriveTitle(t)) + '">' + esc(deriveTitle(t)) + '</span>'
        + '</div>'
        + '<div class="task-sub">'
        + '<span class="meta-chip">ID <code>' + esc(t.id) + '</code></span>'
        + (t.project ? '<span class="meta-chip" title="' + esc(t.project) + '">Project <code>' + esc(shortProject(t.project)) + '</code></span>' : '')
        + '<span class="meta-chip">Duration <strong>' + esc(fmtDur(t.started_at, t.finished_at)) + '</strong></span>'
        + '<span class="meta-chip" title="' + esc(fmtTime(t.started_at)) + '">Started ' + esc(fmtRelTime(t.started_at)) + '</span>'
        + (t.finished_at ? '<span class="meta-chip" title="' + esc(fmtTime(t.finished_at)) + '">Finished ' + esc(fmtRelTime(t.finished_at)) + '</span>' : '')
        + '</div></div>'
        + '<div class="task-right">'
        + '<span class="pill st-' + esc(t.status) + '">' + statusLabel + '</span>'
        + '<span class="chevron" aria-hidden="true">&#9654;</span>'
        + '</div>';

      const body = document.createElement('div');
      body.className = 'task-body';
      body.innerHTML = '<div class="section-bar">'
        + '<span class="section-label">Command</span>'
        + '<div class="task-actions">'
        + '<button type="button" class="btn-sm btn-copy-cmd">Copy Command</button>'
        + '<button type="button" class="btn-sm btn-copy-id">Copy ID</button>'
        + '<button type="button" class="btn-sm btn-copy-sess hidden"></button>'
        + ((canKill && isRunning) ? '<button type="button" class="btn-sm danger btn-kill">Kill Task</button>' : '')
        + '</div></div>'
        + '<pre class="cmd-pre">' + esc(t.command || t.id) + '</pre>'
        + '<div class="section-bar">'
        + '<span class="section-label">Output <span class="trunc-badge hidden">truncated</span></span>'
        + '<div class="task-actions">'
        + '<button type="button" class="btn-sm btn-copy-out">Copy Output</button>'
        + '<button type="button" class="btn-sm btn-wrap">No-wrap</button>'
        + '<button type="button" class="btn-sm btn-bottom">Bottom</button>'
        + '<button type="button" class="btn-sm btn-reload-out">Reload</button>'
        + '</div></div>'
        + '<pre class="out-pre"></pre>';

      const outPre = body.querySelector('.out-pre');
      const sessBtn = body.querySelector('.btn-copy-sess');
      const truncBadge = body.querySelector('.trunc-badge');
      const wrapBtn = body.querySelector('.btn-wrap');

      head.addEventListener('click', () => {
        const nowOpen = card.classList.toggle('open');
        if (nowOpen) {
          openIds.add(t.id);
          if (detailCache.has(t.id)) {
            applyDetailToDom(detailCache.get(t.id), outPre, sessBtn, truncBadge);
          }
          loadDetail(t.id, body);
        } else {
          openIds.delete(t.id);
        }
      });
      body.querySelector('.btn-copy-cmd').addEventListener('click', e => copyText(t.command || t.id, e.currentTarget));
      body.querySelector('.btn-copy-id').addEventListener('click', e => copyText(t.id, e.currentTarget));
      sessBtn.addEventListener('click', e => copyText(sessBtn.dataset.sess || '', e.currentTarget));
      body.querySelector('.btn-copy-out').addEventListener('click', e => copyText(outPre.textContent || '', e.currentTarget));
      wrapBtn.addEventListener('click', () => {
        const isNowrap = outPre.classList.toggle('nowrap');
        wrapBtn.textContent = isNowrap ? 'Wrap' : 'No-wrap';
        wrapBtn.classList.toggle('active-toggle', isNowrap);
      });
      body.querySelector('.btn-bottom').addEventListener('click', () => { outPre.scrollTop = outPre.scrollHeight; });
      body.querySelector('.btn-reload-out').addEventListener('click', () => loadDetail(t.id, body));
      const killBtn = body.querySelector('.btn-kill');
      if (killBtn) killBtn.addEventListener('click', () => killTask(t.id));

      card.appendChild(head);
      card.appendChild(body);
      listEl.appendChild(card);

      if (isOpen) {
        if (detailCache.has(t.id)) {
          applyDetailToDom(detailCache.get(t.id), outPre, sessBtn, truncBadge);
        }
        if (isRunning || !detailCache.has(t.id)) {
          loadDetail(t.id, body);
        }
      }
    }
  }

  function render(data) {
    lastData = data;
    const tasks = data.tasks || [];
    let running = 0, completed = 0, failed = 0, timedOut = 0;
    const projects = new Set();
    for (const t of tasks) {
      if (t.project) projects.add(t.project);
      if (t.status === 'running') running++;
      else if (t.status === 'completed') completed++;
      else if (t.status === 'timed_out') timedOut++;
      else failed++;

      const prev = prevStatus.get(t.id);
      if (alertsEnabled && Notification.permission === 'granted' && prev === 'running' && t.status !== 'running') {
        new Notification('workspace-mcp task ' + t.status, {
          body: deriveTitle(t) + (t.project ? ' [' + shortProject(t.project) + ']' : '')
        });
      }
      prevStatus.set(t.id, t.status);
    }

    document.getElementById('kpi-all').textContent = String(tasks.length);
    document.getElementById('kpi-running').textContent = String(running);
    document.getElementById('kpi-completed').textContent = String(completed);
    document.getElementById('kpi-failed').textContent = String(failed);
    document.getElementById('kpi-timed_out').textContent = String(timedOut);

    const sortedProjects = Array.from(projects).sort();
    const currentOpt = projectFilter;
    projectSelect.innerHTML = '<option value="">All projects</option>';
    for (const p of sortedProjects) {
      const opt = document.createElement('option');
      opt.value = p;
      opt.textContent = shortProject(p);
      opt.title = p;
      if (p === currentOpt) opt.selected = true;
      projectSelect.appendChild(opt);
    }

    const notifText = (data.notifications && data.notifications.length) ? data.notifications.join(', ') : 'none';
    notifEl.innerHTML = 'Push: <code>' + esc(notifText) + '</code>';
    updatedAtEl.textContent = 'Updated ' + fmtTime(data.server_time);

    renderList();

    if (!paused) {
      const nextMs = running > 0 ? 5000 : 30000;
      pollEl.textContent = 'Auto-refresh: ' + (nextMs / 1000) + 's';
      clearTimeout(timer);
      timer = setTimeout(fetchTasks, nextMs);
    }
  }

  async function fetchTasks() {
    try {
      const r = await fetch(basePath + '/api', {credentials: 'same-origin'});
      if (r.status === 401) { window.location.href = basePath + '/login'; return; }
      if (!r.ok) {
        showError('Failed to load tasks (HTTP ' + r.status + ') — showing last available state.');
        if (!paused) {
          clearTimeout(timer);
          timer = setTimeout(fetchTasks, 10000);
        }
        return;
      }
      clearError();
      render(await r.json());
    } catch (err) {
      showError('Network error: ' + err);
      if (!paused) {
        clearTimeout(timer);
        timer = setTimeout(fetchTasks, 10000);
      }
    }
  }

  for (const card of kpiCards) {
    card.addEventListener('click', () => {
      const f = card.dataset.filter || 'all';
      statusFilter = (statusFilter === f && f !== 'all') ? 'all' : f;
      for (const c of kpiCards) c.classList.toggle('active', (c.dataset.filter || 'all') === statusFilter);
      renderList();
    });
  }
  searchInput.addEventListener('input', () => { searchQuery = searchInput.value.trim(); renderList(); });
  projectSelect.addEventListener('change', () => { projectFilter = projectSelect.value; renderList(); });
  clearFiltersBtn.addEventListener('click', () => {
    statusFilter = 'all';
    projectFilter = '';
    searchQuery = '';
    searchInput.value = '';
    projectSelect.value = '';
    for (const c of kpiCards) c.classList.toggle('active', (c.dataset.filter || 'all') === 'all');
    renderList();
  });
  document.getElementById('btn-refresh').addEventListener('click', fetchTasks);
  document.getElementById('btn-retry').addEventListener('click', fetchTasks);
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
			errAccessDenied := errors.New("access denied for task project")
			killed, killErr := deps.Tasks.KillBGAuthorized(taskID, func(project string) error {
				if !taskVisibleToClient(authz, clientID, project) {
					return errAccessDenied
				}
				return nil
			})
			if killErr != nil {
				if errors.Is(killErr, errAccessDenied) {
					writeJSONError(w, http.StatusForbidden, errAccessDenied.Error())
					return
				}
				if strings.Contains(strings.ToLower(killErr.Error()), "not found") {
					writeJSONError(w, http.StatusNotFound, killErr.Error())
					return
				}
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

type discardResponseWriter struct {
	header http.Header
}

func newDiscardResponseWriter() *discardResponseWriter {
	return &discardResponseWriter{header: make(http.Header)}
}

func (d *discardResponseWriter) Header() http.Header         { return d.header }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardResponseWriter) WriteHeader(_ int)           {}

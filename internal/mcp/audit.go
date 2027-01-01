package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

const (
	auditStatusOK     = "ok"
	auditStatusDenied = "denied"
	auditStatusError  = "error"
)

var errAccessDenied = errors.New("access denied")

type toolAuditContextKey struct{}

type toolAuditState struct {
	mu        sync.Mutex
	project   string
	actionKey string
	denied    bool
	err       error
}

func withToolAuditState(ctx context.Context) (context.Context, *toolAuditState) {
	state := &toolAuditState{}
	return context.WithValue(ctx, toolAuditContextKey{}, state), state
}

func setAuditProject(ctx context.Context, project string) {
	p := strings.TrimSpace(project)
	if p == "" || ctx == nil {
		return
	}
	if state, ok := ctx.Value(toolAuditContextKey{}).(*toolAuditState); ok && state != nil {
		state.mu.Lock()
		state.project = p
		state.mu.Unlock()
	}
}

func setAuditActionKey(ctx context.Context, actionKey string) {
	k := strings.TrimSpace(actionKey)
	if k == "" || ctx == nil {
		return
	}
	if state, ok := ctx.Value(toolAuditContextKey{}).(*toolAuditState); ok && state != nil {
		state.mu.Lock()
		state.actionKey = k
		state.mu.Unlock()
	}
}

func markAuditDenied(ctx context.Context) {
	if ctx == nil {
		return
	}
	if state, ok := ctx.Value(toolAuditContextKey{}).(*toolAuditState); ok && state != nil {
		state.mu.Lock()
		state.denied = true
		state.mu.Unlock()
	}
}

// recordAuditError attaches the original typed Go error to the audit context so
// auditReceivingMiddleware can classify via errors.Is even after go-sdk converts
// handler errors into CallToolResult{IsError: true}.
func recordAuditError(ctx context.Context, err error) {
	if ctx == nil || err == nil {
		return
	}
	if state, ok := ctx.Value(toolAuditContextKey{}).(*toolAuditState); ok && state != nil {
		state.mu.Lock()
		state.err = err
		state.mu.Unlock()
	}
}

// addAuditedTool registers an MCP tool whose handler errors are recorded into
// the audit context before go-sdk converts them into CallToolResult{IsError: true}.
//
// Why: go-sdk catches tool handler errors and returns (CallToolResult{IsError: true}, nil)
// to receiving middleware, erasing typed errcode.Code and sentinel errors (os.ErrNotExist,
// context.DeadlineExceeded, exec.ErrNotFound, workspace.ErrPatch*). Recording them here
// ensures every built-in tool gets exact typed error_kind classification.
func addAuditedTool[In, Out any](srv *sdkmcp.Server, tool *sdkmcp.Tool, handler sdkmcp.ToolHandlerFor[In, Out]) {
	sdkmcp.AddTool(srv, tool, func(ctx context.Context, req *sdkmcp.CallToolRequest, in In) (*sdkmcp.CallToolResult, Out, error) {
		res, out, err := handler(ctx, req, in)
		if err != nil {
			recordAuditError(ctx, err)
		}
		return res, out, err
	})
}

func (s *toolAuditState) snapshot() (project, actionKey string, denied bool, err error) {
	if s == nil {
		return "", "", false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.project, s.actionKey, s.denied, s.err
}

// auditReceivingMiddleware emits a structured slog.Info record for every MCP tools/call
// invocation carrying client_id, tool_name, resolved project (when applicable),
// status (ok/denied/error), and duration_ms—without ever logging secrets, tokens, or payloads.
func auditReceivingMiddleware(logger *slog.Logger, ws *workspace.Service, tasks *task.Manager, cfg *config.Config) sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}

			start := time.Now()
			auditCtx, state := withToolAuditState(ctx)

			var toolName string
			var rawArgs json.RawMessage
			if req != nil && req.GetParams() != nil {
				if params, ok := req.GetParams().(*sdkmcp.CallToolParamsRaw); ok && params != nil {
					toolName = strings.TrimSpace(params.Name)
					rawArgs = params.Arguments
				}
			}

			res, err := next(auditCtx, method, req)

			project, actionKey, denied, recordedErr := state.snapshot()
			if project == "" && len(rawArgs) > 0 {
				project = resolveAuditProjectFromRawArgs(toolName, rawArgs, ws, tasks, cfg)
			}

			status := auditStatusOK
			switch {
			case denied || errors.Is(err, errAccessDenied):
				status = auditStatusDenied
			case err != nil:
				status = auditStatusError
			default:
				if callRes, ok := res.(*sdkmcp.CallToolResult); ok && callRes != nil && callRes.IsError {
					status = auditStatusError
				}
			}

			log := logger
			if log == nil {
				log = slog.Default()
			}
			attrs := make([]any, 0, 16)
			attrs = append(attrs,
				"client_id", security.OAuthClientIDFromContext(ctx),
				"tool_name", toolName,
			)
			if actionKey != "" {
				attrs = append(attrs, "action_key", actionKey)
			}
			if project != "" {
				attrs = append(attrs, "project", project)
			}
			attrs = append(attrs,
				"status", status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
			if status != auditStatusOK {
				auditErr := err
				if auditErr == nil {
					auditErr = recordedErr
				}
				errKind, errSummary := classifyAndSummarizeAuditError(toolName, status, res, auditErr)
				attrs = append(attrs, "error_kind", errKind)
				if errSummary != "" {
					attrs = append(attrs, "error_summary", errSummary)
				}
			}
			log.Info("mcp tool call", attrs...)

			return res, err
		}
	}
}

// resolveAuditProjectFromRawArgs best-effort extracts only the canonical "<host>/<owner>/<repo>"
// project identifier when a call fails before the tool handler records it (for example,
// when rejected by RBAC middleware). It never returns raw paths, URLs, or payloads.
func resolveAuditProjectFromRawArgs(toolName string, rawArgs json.RawMessage, ws *workspace.Service, tasks *task.Manager, cfg *config.Config) string {
	var fields struct {
		Action    string          `json:"action"`
		Arguments json.RawMessage `json:"arguments"`
		Project   string          `json:"project"`
		WorkDir   string          `json:"work_dir"`
		Dir       string          `json:"dir"`
		Path      string          `json:"path"`
		Dest      string          `json:"dest"`
		Source    string          `json:"source"`
		ID        string          `json:"id"`
		Provider  string          `json:"provider"`
		Host      string          `json:"host"`
		Owner     string          `json:"owner"`
		Repo      string          `json:"repo"`
		URL       string          `json:"url"`
	}
	if err := json.Unmarshal(rawArgs, &fields); err != nil {
		return ""
	}

	if toolName == "git_workflow" && strings.EqualFold(strings.TrimSpace(fields.Action), "clone") {
		opts := cloneOptionsFromConfig(cfg, task.CloneRepoOptions{
			URL:      fields.URL,
			Provider: fields.Provider,
			Host:     fields.Host,
			Owner:    fields.Owner,
			Repo:     fields.Repo,
		})
		if proj, err := task.ResolveCloneProjectID(opts); err == nil && isCanonicalProjectID(proj) {
			return proj
		}
	}

	if fields.ID != "" && tasks != nil {
		if proj, ok := tasks.TaskProject(fields.ID); ok && isCanonicalProjectID(proj) {
			return proj
		}
	}

	if proj := resolveAuditProjectFields(fields.Project, fields.WorkDir, fields.Dir, fields.Path, fields.Dest, fields.Source, ws); proj != "" {
		return proj
	}

	if len(fields.Arguments) > 0 {
		var nested struct {
			Project string `json:"project"`
			WorkDir string `json:"work_dir"`
			Dir     string `json:"dir"`
			Path    string `json:"path"`
			Dest    string `json:"dest"`
			Source  string `json:"source"`
			ID      string `json:"id"`
		}
		if err := json.Unmarshal(fields.Arguments, &nested); err == nil {
			if nested.ID != "" && tasks != nil {
				if proj, ok := tasks.TaskProject(nested.ID); ok && isCanonicalProjectID(proj) {
					return proj
				}
			}
			if proj := resolveAuditProjectFields(nested.Project, nested.WorkDir, nested.Dir, nested.Path, nested.Dest, nested.Source, ws); proj != "" {
				return proj
			}
		}
	}
	return ""
}

func resolveAuditProjectFields(project, workDir, dir, path, dest, source string, ws *workspace.Service) string {
	if ws != nil {
		if project != "" {
			if proj, err := ws.ResolveProject(project); err == nil && isCanonicalProjectID(proj) {
				return proj
			}
		}
		for _, candidate := range []string{workDir, dir, path, dest, source} {
			if strings.TrimSpace(candidate) == "" {
				continue
			}
			if proj, err := ws.ResolvePathProject(candidate); err == nil && isCanonicalProjectID(proj) {
				return proj
			}
		}
	}
	return ""
}

func isCanonicalProjectID(project string) bool {
	trimmed := strings.Trim(strings.TrimSpace(project), "/")
	if trimmed == "" {
		return false
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}

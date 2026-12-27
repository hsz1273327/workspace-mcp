package mcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

// DispatchSubagentInput is the input schema for the write-capable, always-async dispatch_subagent MCP tool.
type DispatchSubagentInput struct {
	Project       string   `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical <host>/<owner>/<repo> project ID; auto-derived from work_dir if omitted"`
	WorkDir       string   `json:"work_dir,omitempty" jsonschema:"Working directory inside an authorized repository using dot-free workspace alias (ws_...) or canonical <host>/<owner>/<repo>/... (defaults to project if omitted)"`
	Title         string   `json:"title,omitempty" jsonschema:"Optional short task label (e.g. '#86 implement dispatch_subagent') included in bg_task(action=list) and completion notifications for self-describing async wake-ups"`
	Prompt        string   `json:"prompt" jsonschema:"Complete task brief / instructions delivered to the sideloaded subagent via stdin"`
	SessionID     string   `json:"session_id,omitempty" jsonschema:"Optional pi session ID to resume/continue an existing subagent session (requires subagent.session_dir)"`
	Model         string   `json:"model,omitempty" jsonschema:"Optional model override for this dispatch run"`
	Provider      string   `json:"provider,omitempty" jsonschema:"Optional provider override for this dispatch run"`
	Role          string   `json:"role,omitempty" jsonschema:"Named subagent role profile from subagent.roles (e.g. assistant, clerk); required when subagent.roles is configured"`
	WritablePaths []string `json:"writable_paths,omitempty" jsonschema:"Optional relative path/glob write allowlist override (only permitted when the role sets allow_write_override=true)"`
	ExecMode      string   `json:"exec_mode,omitempty" jsonschema:"Optional execution mode override: subagent (default) or devcontainer (routes build/test commands through control-plane DevContainer bridge)"`
	TimeoutSec    int      `json:"timeout_sec,omitempty" jsonschema:"Optional maximum lifetime in seconds (defaults to subagent.default_timeout, default 1800s; bounded by subagent.max_timeout, default 3600s). Set higher (e.g. 2400-3600) for large multi-file tasks."`
}

type resolvedDispatchParams struct {
	projectID   string
	repoRoot    string
	workDir     string
	title       string
	label       string
	rolePolicy  *subagent.ResolvedRolePolicy
	execMode    string
	effModel    string
	effProvider string
	timeout     time.Duration
}

func resolveDispatchParams(ctx context.Context, deps Dependencies, authz *security.ClientAuthorizer, input DispatchSubagentInput) (*resolvedDispatchParams, error) {
	target := strings.TrimSpace(input.WorkDir)
	if target == "" {
		target = strings.TrimSpace(input.Project)
	}
	if target == "" {
		return nil, errors.New("either work_dir or project is required")
	}
	if strings.TrimSpace(input.Prompt) == "" {
		return nil, errors.New("prompt is required")
	}
	if err := subagent.ValidateSessionID(input.SessionID); err != nil {
		return nil, err
	}

	projectID, repoRoot, workDir, err := deps.Workspace.ResolveWorkDir(target)
	if err != nil {
		return nil, err
	}
	if explicitProj := strings.TrimSpace(input.Project); explicitProj != "" && strings.TrimSpace(input.WorkDir) != "" {
		explicitID, _, _, projErr := deps.Workspace.ResolveWorkDir(explicitProj)
		if projErr != nil {
			return nil, projErr
		}
		if explicitID != projectID {
			return nil, fmt.Errorf("project %q does not match work_dir project %q", explicitID, projectID)
		}
	}
	if err := authorizeProjectID(ctx, authz, projectID); err != nil {
		return nil, err
	}
	st, statErr := os.Stat(workDir)
	if statErr != nil {
		return nil, fmt.Errorf("work_dir %q is not accessible: %w", target, statErr)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("work_dir %q must be a directory", target)
	}

	title := sanitizeOneLineTitle(input.Title)
	label := fmt.Sprintf("dispatch_subagent (%s)", projectID)
	if title != "" {
		label = fmt.Sprintf("dispatch_subagent: %s (%s)", title, projectID)
	}

	subCfg := deps.Subagent.Config()
	if strings.TrimSpace(input.SessionID) != "" && strings.TrimSpace(subCfg.SessionDir) == "" {
		return nil, errors.New("session_id requires subagent.session_dir to be configured")
	}
	rolePolicy, roleErr := subagent.ResolveRolePolicy(subCfg, input.Role, input.WritablePaths)
	if roleErr != nil {
		return nil, roleErr
	}

	execMode, err := resolveDispatchExecMode(input.ExecMode, rolePolicy, subCfg.DispatchExecModePrefer)
	if err != nil {
		return nil, err
	}

	effModel := strings.TrimSpace(input.Model)
	if effModel == "" {
		effModel = rolePolicy.Model
	}
	effProvider := strings.TrimSpace(input.Provider)
	if effProvider == "" {
		effProvider = rolePolicy.Provider
	}

	timeout, err := parseOptionalTimeoutSec("timeout_sec", input.TimeoutSec)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 && rolePolicy.Timeout > 0 {
		timeout = rolePolicy.Timeout
	}
	if timeout <= 0 {
		timeout = subCfg.DefaultTimeout.Duration
	}
	if subCfg.MaxTimeout.Duration > 0 && timeout > subCfg.MaxTimeout.Duration {
		timeout = subCfg.MaxTimeout.Duration
	}

	return &resolvedDispatchParams{
		projectID:   projectID,
		repoRoot:    repoRoot,
		workDir:     workDir,
		title:       title,
		label:       label,
		rolePolicy:  rolePolicy,
		execMode:    execMode,
		effModel:    effModel,
		effProvider: effProvider,
		timeout:     timeout,
	}, nil
}

func resolveDispatchExecMode(rawInput string, rolePolicy *subagent.ResolvedRolePolicy, prefer string) (string, error) {
	inputExecMode := strings.ToLower(strings.TrimSpace(rawInput))
	if inputExecMode == "direct" {
		inputExecMode = "subagent"
	}
	if inputExecMode != "" && inputExecMode != "subagent" && inputExecMode != "devcontainer" {
		return "", fmt.Errorf("invalid exec_mode %q (must be \"subagent\" or \"devcontainer\")", rawInput)
	}
	if rolePolicy.ExecMode != "" && inputExecMode != "" && inputExecMode != rolePolicy.ExecMode {
		return "", fmt.Errorf("role %q mandates exec_mode=%q and cannot be overridden to %q", rolePolicy.RoleName, rolePolicy.ExecMode, inputExecMode)
	}
	execMode := inputExecMode
	if execMode == "" {
		execMode = rolePolicy.ExecMode
	}
	if execMode == "" {
		execMode = strings.ToLower(strings.TrimSpace(prefer))
	}
	if execMode == "" {
		execMode = "subagent"
	}
	if execMode != "subagent" && execMode != "devcontainer" {
		return "", fmt.Errorf("invalid exec_mode %q (must be \"subagent\" or \"devcontainer\")", execMode)
	}
	return execMode, nil
}

type dispatchRunState struct {
	prepCmd       *subagent.PreparedCommand
	bridge        *task.SubagentExecBridge
	releaseScoped func()
	snapshot      *subagent.WorkspaceSnapshot
	policyOnce    sync.Once
	policyFooter  string
	bridgeToken   atomic.Pointer[string]
}

func (st *dispatchRunState) enforceRolePolicy(params *resolvedDispatchParams) string {
	st.policyOnce.Do(func() {
		if st.prepCmd != nil && st.prepCmd.Cancel != nil {
			st.prepCmd.Cancel()
		}
		if st.bridge != nil {
			st.bridge.Close()
		}
		if !params.rolePolicy.EnforceScope || st.snapshot == nil {
			return
		}
		audit, auditErr := subagent.EnforceWritePolicy(st.snapshot, params.repoRoot, params.rolePolicy.WritablePaths, params.rolePolicy.DeniedPaths)
		if auditErr != nil {
			slog.Error("role write-policy enforcement failed", "project", params.projectID, "role", params.rolePolicy.RoleName, "error", auditErr)
			st.policyFooter = subagent.FormatWritePolicyErrorFooter(auditErr)
			return
		}
		st.policyFooter = subagent.FormatWritePolicyFooter(audit)
	})
	return st.policyFooter
}

func (st *dispatchRunState) prepareCommand(taskCtx context.Context, deps Dependencies, params *resolvedDispatchParams, input DispatchSubagentInput) (*exec.Cmd, func(), error) {
	if params.rolePolicy.EnforceScope {
		snap, snapErr := subagent.CaptureWorkspaceSnapshot(params.repoRoot)
		if snapErr != nil {
			return nil, nil, fmt.Errorf("capture pre-dispatch workspace snapshot: %w", snapErr)
		}
		st.snapshot = snap
	}
	var extraEnv []string
	prompt := input.Prompt
	if params.rolePolicy.SystemPrompt != "" {
		prompt = params.rolePolicy.SystemPrompt + "\n\n" + prompt
	}
	var extraRWPaths []string
	var extraROExecPaths []string
	if params.execMode == "devcontainer" {
		rt := strings.TrimSpace(deps.Subagent.Config().Runtime)
		if rt == "" || strings.EqualFold(rt, "docker") {
			return nil, nil, fmt.Errorf("devcontainer bridge fail-closed for %q: exec_mode=devcontainer requires subagent.runtime=direct (host unix bridge socket is not mounted into docker subagent containers)", params.projectID)
		}
		br, brErr := deps.Tasks.StartSubagentDevContainerBridge(taskCtx, params.projectID, params.repoRoot, params.workDir)
		if brErr != nil {
			return nil, nil, brErr
		}
		st.bridge = br
		if tok := br.Token(); tok != "" {
			st.bridgeToken.Store(&tok)
		}
		extraEnv = br.EnvVars()
		if sockDir := br.SocketDir(); sockDir != "" {
			extraRWPaths = append(extraRWPaths, sockDir)
		}
		if execBin := br.ExecBin(); execBin != "" {
			extraROExecPaths = append(extraROExecPaths, execBin)
		}
		prompt = br.PromptNotice() + prompt
	}
	pc, prepErr := deps.Subagent.PrepareCommand(taskCtx, subagent.RunRequest{
		Mode:             subagent.ModeDispatch,
		WorkDir:          params.workDir,
		Prompt:           prompt,
		SessionID:        input.SessionID,
		Model:            params.effModel,
		Provider:         params.effProvider,
		ExtraEnv:         extraEnv,
		ExtraArgs:        params.rolePolicy.ExtraArgs,
		WritablePaths:    params.rolePolicy.WritablePaths,
		DeniedPaths:      params.rolePolicy.DeniedPaths,
		EnforceScope:     params.rolePolicy.EnforceScope,
		ExtraRWPaths:     extraRWPaths,
		ExtraROExecPaths: extraROExecPaths,
	})
	if prepErr != nil {
		if st.bridge != nil {
			st.bridge.Close()
			st.bridge = nil
		}
		return nil, nil, prepErr
	}
	st.prepCmd = pc
	cancelAll := func() {
		if pc.Cancel != nil {
			pc.Cancel()
		}
		if st.bridge != nil {
			st.bridge.Close()
		}
	}
	return pc.Cmd, cancelAll, nil
}

func registerDispatchSubagentTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	if deps.Subagent == nil || deps.Config == nil || !deps.Config.Sideload.Subagent.DispatchEnabled {
		return
	}

	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        security.ToolDispatchSubagent,
		Description: "Dispatch a general-purpose, write-capable coding task asynchronously to the sideloaded subagent (pi). Always returns immediately with a task_id (never blocks the caller session); monitor via bg_task(action=wait|list|kill) or rely on the completion notification (which includes parsed session_id and final output). Supports session_id resume.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input DispatchSubagentInput) (*sdkmcp.CallToolResult, any, error) {
		params, err := resolveDispatchParams(ctx, deps, authz, input)
		if err != nil {
			return nil, nil, err
		}
		state := &dispatchRunState{}
		if params.rolePolicy.EnforceScope {
			rel, lockErr := deps.Tasks.BeginScopedDispatch(params.repoRoot)
			if lockErr != nil {
				return nil, nil, lockErr
			}
			state.releaseScoped = rel
		}

		redactMaxLen := deps.Subagent.RedactMaxLen()
		if params.execMode == "devcontainer" && redactMaxLen < task.BridgeTokenMaxEscapedLen {
			//Why: SubagentExecBridge generates a 64-hex-char ephemeral bearer token which
			// expands across multi-layer backslash-doubled or \u005c-chain JSON escaping
			// (BridgeTokenMaxEscapedLen = 1344 bytes at 21x; rare recursive 6^k encodings are
			// excluded from streaming overlap); ensure the stream redactor overlap window
			// covers it across chunk boundaries.
			redactMaxLen = task.BridgeTokenMaxEscapedLen
		}

		bgInfo, err := deps.Tasks.StartExternalBG(task.ExternalBGOptions{
			IDPrefix:                  "sub",
			Project:                   params.projectID,
			RepoRoot:                  params.repoRoot,
			WorkDir:                   params.workDir,
			CommandLabel:              params.label,
			Timeout:                   params.timeout,
			AllowDuringScopedDispatch: params.rolePolicy.EnforceScope,
			Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
				return state.prepareCommand(taskCtx, deps, params, input)
			},
			Redact: func(p []byte) []byte {
				//Why: Redact both configured LLM API keys and the ephemeral DevContainer
				// bridge bearer token in a single JSON-escape-aware pass so printing env or
				// emitting \u00XX-escaped token bytes cannot persist it to task logs.
				if tp := state.bridgeToken.Load(); tp != nil && *tp != "" {
					return deps.Subagent.RedactSecretsWithExtra(p, *tp)
				}
				return deps.Subagent.RedactSecrets(p)
			},
			RedactMaxLen: redactMaxLen,
			WrapOutput:   subagentLogCompactorWrapper(deps),
			FormatSummary: func(raw []byte) string {
				base := deps.Subagent.FormatSummary(raw)
				if footer := state.enforceRolePolicy(params); footer != "" {
					return base + footer
				}
				return base
			},
			BeforeReap: func() {
				if state.prepCmd != nil {
					state.prepCmd.MarkReaped()
				}
			},
			OnReaped: func() {
				if state.prepCmd != nil {
					state.prepCmd.MarkReaped()
				}
			},
			OnComplete: func(_ task.BGStatus) {
				_ = state.enforceRolePolicy(params)
				if state.bridge != nil {
					state.bridge.Close()
				}
				//Why: Release the subagent process/temp resources BEFORE releasing the
				// repo-scoped lock so concurrent tasks cannot observe leftover artifacts.
				if state.prepCmd != nil {
					state.prepCmd.Release()
				}
				if state.releaseScoped != nil {
					state.releaseScoped()
				}
			},
		})
		if err != nil {
			if state.releaseScoped != nil {
				state.releaseScoped()
			}
			return nil, nil, err
		}

		notifChannels, tasksURL, asyncHint := buildAsyncHint(deps.Config, "Task")
		resp := map[string]any{
			"task_id":       bgInfo.ID,
			"project":       params.projectID,
			"work_dir":      params.workDir,
			"exec_mode":     params.execMode,
			"status":        bgInfo.Status,
			"log_path":      bgInfo.LogPath,
			"notifications": notifChannels,
			"async_hint":    asyncHint,
		}
		if params.rolePolicy.RoleName != "" {
			resp["role"] = params.rolePolicy.RoleName
		}
		if tasksURL != "" {
			resp["tasks_url"] = tasksURL
		}
		if params.title != "" {
			resp["title"] = params.title
		}
		if sid := strings.TrimSpace(input.SessionID); sid != "" {
			resp["session_id"] = sid
		}
		return jsonToolResult(resp)
	})
}

func sanitizeOneLineTitle(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if runes := []rune(s); len(runes) > 120 {
		s = string(runes[:120])
	}
	return strings.TrimSpace(s)
}

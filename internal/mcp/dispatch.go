package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"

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

func registerDispatchSubagentTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	if deps.Subagent == nil || deps.Config == nil || !deps.Config.Subagent.DispatchEnabled {
		return
	}

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        security.ToolDispatchSubagent,
		Description: "Dispatch a general-purpose, write-capable coding task asynchronously to the sideloaded subagent (pi). Always returns immediately with a task_id (never blocks the caller session); monitor via bg_task(action=wait|list|kill) or rely on the completion notification (which includes parsed session_id and final output). Supports session_id resume.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input DispatchSubagentInput) (*sdkmcp.CallToolResult, any, error) {
		target := strings.TrimSpace(input.WorkDir)
		if target == "" {
			target = strings.TrimSpace(input.Project)
		}
		if target == "" {
			return nil, nil, errors.New("either work_dir or project is required")
		}
		if strings.TrimSpace(input.Prompt) == "" {
			return nil, nil, errors.New("prompt is required")
		}
		if err := subagent.ValidateSessionID(input.SessionID); err != nil {
			return nil, nil, err
		}

		projectID, repoRoot, workDir, err := deps.Workspace.ResolveWorkDir(target)
		if err != nil {
			return nil, nil, err
		}
		if explicitProj := strings.TrimSpace(input.Project); explicitProj != "" && strings.TrimSpace(input.WorkDir) != "" {
			explicitID, _, _, projErr := deps.Workspace.ResolveWorkDir(explicitProj)
			if projErr != nil {
				return nil, nil, projErr
			}
			if explicitID != projectID {
				return nil, nil, fmt.Errorf("project %q does not match work_dir project %q", explicitID, projectID)
			}
		}
		if err := authorizeProjectID(ctx, authz, projectID); err != nil {
			return nil, nil, err
		}
		st, statErr := os.Stat(workDir)
		if statErr != nil {
			return nil, nil, fmt.Errorf("work_dir %q is not accessible: %w", target, statErr)
		}
		if !st.IsDir() {
			return nil, nil, fmt.Errorf("work_dir %q must be a directory", target)
		}

		title := sanitizeOneLineTitle(input.Title)
		label := fmt.Sprintf("dispatch_subagent (%s)", projectID)
		if title != "" {
			label = fmt.Sprintf("dispatch_subagent: %s (%s)", title, projectID)
		}

		subCfg := deps.Subagent.Config()
		if strings.TrimSpace(input.SessionID) != "" && strings.TrimSpace(subCfg.SessionDir) == "" {
			return nil, nil, errors.New("session_id requires subagent.session_dir to be configured")
		}
		rolePolicy, roleErr := subagent.ResolveRolePolicy(subCfg, input.Role, input.WritablePaths)
		if roleErr != nil {
			return nil, nil, roleErr
		}

		inputExecMode := strings.ToLower(strings.TrimSpace(input.ExecMode))
		if inputExecMode == "direct" {
			inputExecMode = "subagent"
		}
		if inputExecMode != "" && inputExecMode != "subagent" && inputExecMode != "devcontainer" {
			return nil, nil, fmt.Errorf("invalid exec_mode %q (must be \"subagent\" or \"devcontainer\")", input.ExecMode)
		}
		if rolePolicy.ExecMode != "" && inputExecMode != "" && inputExecMode != rolePolicy.ExecMode {
			return nil, nil, fmt.Errorf("role %q mandates exec_mode=%q and cannot be overridden to %q", rolePolicy.RoleName, rolePolicy.ExecMode, inputExecMode)
		}
		execMode := inputExecMode
		if execMode == "" {
			execMode = rolePolicy.ExecMode
		}
		if execMode == "" {
			execMode = strings.ToLower(strings.TrimSpace(subCfg.DispatchExecModePrefer))
		}
		if execMode == "" {
			execMode = "subagent"
		}
		if execMode != "subagent" && execMode != "devcontainer" {
			return nil, nil, fmt.Errorf("invalid exec_mode %q (must be \"subagent\" or \"devcontainer\")", execMode)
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
			return nil, nil, err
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

		var (
			prepCmd       *subagent.PreparedCommand
			bridge        *task.SubagentExecBridge
			releaseScoped func()
			snapshot      *subagent.WorkspaceSnapshot
			policyOnce    sync.Once
			policyFooter  string
		)
		enforceRolePolicy := func() string {
			policyOnce.Do(func() {
				if prepCmd != nil && prepCmd.Cancel != nil {
					prepCmd.Cancel()
				}
				if bridge != nil {
					bridge.Close()
				}
				if !rolePolicy.EnforceScope || snapshot == nil {
					return
				}
				audit, auditErr := subagent.EnforceWritePolicy(snapshot, repoRoot, rolePolicy.WritablePaths, rolePolicy.DeniedPaths)
				if auditErr != nil {
					slog.Error("role write-policy enforcement failed", "project", projectID, "role", rolePolicy.RoleName, "error", auditErr)
					policyFooter = subagent.FormatWritePolicyErrorFooter(auditErr)
					return
				}
				policyFooter = subagent.FormatWritePolicyFooter(audit)
			})
			return policyFooter
		}

		if rolePolicy.EnforceScope {
			rel, lockErr := deps.Tasks.BeginScopedDispatch(repoRoot)
			if lockErr != nil {
				return nil, nil, lockErr
			}
			releaseScoped = rel
		}

		var bridgeToken atomic.Pointer[string]
		redactMaxLen := deps.Subagent.RedactMaxLen()
		if execMode == "devcontainer" {
			//Why: SubagentExecBridge generates a 64-hex-char ephemeral bearer token; ensure
			// the stream redactor overlap window covers it across arbitrary chunk boundaries.
			if redactMaxLen < 64 {
				redactMaxLen = 64
			}
		}

		bgInfo, err := deps.Tasks.StartExternalBG(task.ExternalBGOptions{
			IDPrefix:                  "sub",
			Project:                   projectID,
			RepoRoot:                  repoRoot,
			WorkDir:                   workDir,
			CommandLabel:              label,
			Timeout:                   timeout,
			AllowDuringScopedDispatch: rolePolicy.EnforceScope,
			Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
				if rolePolicy.EnforceScope {
					snap, snapErr := subagent.CaptureWorkspaceSnapshot(repoRoot)
					if snapErr != nil {
						return nil, nil, fmt.Errorf("capture pre-dispatch workspace snapshot: %w", snapErr)
					}
					snapshot = snap
				}
				var extraEnv []string
				prompt := input.Prompt
				if rolePolicy.SystemPrompt != "" {
					prompt = rolePolicy.SystemPrompt + "\n\n" + prompt
				}
				var extraRWPaths []string
				var extraROExecPaths []string
				if execMode == "devcontainer" {
					rt := strings.TrimSpace(deps.Subagent.Config().Runtime)
					if rt == "" || strings.EqualFold(rt, "docker") {
						return nil, nil, fmt.Errorf("devcontainer bridge fail-closed for %q: exec_mode=devcontainer requires subagent.runtime=direct (host unix bridge socket is not mounted into docker subagent containers)", projectID)
					}
					br, brErr := deps.Tasks.StartSubagentDevContainerBridge(taskCtx, projectID, repoRoot, workDir)
					if brErr != nil {
						return nil, nil, brErr
					}
					bridge = br
					if tok := br.Token(); tok != "" {
						bridgeToken.Store(&tok)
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
					WorkDir:          workDir,
					Prompt:           prompt,
					SessionID:        input.SessionID,
					Model:            effModel,
					Provider:         effProvider,
					ExtraEnv:         extraEnv,
					ExtraArgs:        rolePolicy.ExtraArgs,
					WritablePaths:    rolePolicy.WritablePaths,
					DeniedPaths:      rolePolicy.DeniedPaths,
					EnforceScope:     rolePolicy.EnforceScope,
					ExtraRWPaths:     extraRWPaths,
					ExtraROExecPaths: extraROExecPaths,
				})
				if prepErr != nil {
					if bridge != nil {
						bridge.Close()
						bridge = nil
					}
					return nil, nil, prepErr
				}
				prepCmd = pc
				cancelAll := func() {
					if pc.Cancel != nil {
						pc.Cancel()
					}
					if bridge != nil {
						bridge.Close()
					}
				}
				return pc.Cmd, cancelAll, nil
			},
			Redact: func(p []byte) []byte {
				out := deps.Subagent.RedactSecrets(p)
				//Why: Redact the ephemeral DevContainer bridge bearer token so printing env
				// inside a subagent run cannot persist WORKSPACE_MCP_DC_BRIDGE_TOKEN to task logs.
				if tp := bridgeToken.Load(); tp != nil && *tp != "" {
					out = bytes.ReplaceAll(out, []byte(*tp), []byte("[REDACTED]"))
				}
				return out
			},
			RedactMaxLen: redactMaxLen,
			FormatSummary: func(raw []byte) string {
				base := deps.Subagent.FormatSummary(raw)
				footer := enforceRolePolicy()
				if footer != "" {
					return base + footer
				}
				return base
			},
			BeforeReap: func() {
				if prepCmd != nil {
					prepCmd.MarkReaped()
				}
			},
			OnReaped: func() {
				if prepCmd != nil {
					prepCmd.MarkReaped()
				}
			},
			OnComplete: func(_ task.BGStatus) {
				_ = enforceRolePolicy()
				if bridge != nil {
					bridge.Close()
				}
				//Why: Release the subagent process/temp resources BEFORE releasing the
				// repo-scoped lock so concurrent tasks cannot observe leftover artifacts.
				if prepCmd != nil {
					prepCmd.Release()
				}
				if releaseScoped != nil {
					releaseScoped()
				}
			},
		})
		if err != nil {
			if releaseScoped != nil {
				releaseScoped()
			}
			return nil, nil, err
		}

		notifChannels, tasksURL, asyncHint := buildAsyncHint(deps.Config, "Task")
		resp := map[string]any{
			"task_id":       bgInfo.ID,
			"project":       projectID,
			"work_dir":      workDir,
			"exec_mode":     execMode,
			"status":        bgInfo.Status,
			"log_path":      bgInfo.LogPath,
			"notifications": notifChannels,
			"async_hint":    asyncHint,
		}
		if rolePolicy.RoleName != "" {
			resp["role"] = rolePolicy.RoleName
		}
		if tasksURL != "" {
			resp["tasks_url"] = tasksURL
		}
		if title != "" {
			resp["title"] = title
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

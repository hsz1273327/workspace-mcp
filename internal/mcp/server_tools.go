package mcp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxMCPTimeoutSeconds = int64(math.MaxInt64 / time.Second)

// parseOptionalTimeoutSec validates a user-supplied timeout in seconds before converting
// to time.Duration, rejecting negative values and int64 nanosecond-overflow inputs.
func parseOptionalTimeoutSec(field string, sec int) (time.Duration, error) {
	if sec < 0 {
		return 0, errcode.New(errcode.InvalidParams, fmt.Sprintf("%s must be >= 0 (got %d)", field, sec))
	}
	if int64(sec) > maxMCPTimeoutSeconds {
		return 0, errcode.New(errcode.InvalidParams, fmt.Sprintf("%s exceeds maximum supported duration (%d seconds)", field, maxMCPTimeoutSeconds))
	}
	return time.Duration(sec) * time.Second, nil
}

func registerExecutionTools(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, assetsCfg config.AssetsConfig) {
	registerGitWorkflowTool(srv, deps, authz)
	registerRunBashTool(srv, deps, authz)
	registerRunPythonTool(srv, deps, authz)
	registerForgeWorkflowTool(srv, deps, authz)
	registerStartBGTool(srv, deps, authz)
	registerBGTaskTool(srv, deps, authz)
	registerRuntimeOpsTool(srv, deps, authz, assetsCfg)
}

func resolveAndAuthorizeProjectWorkDir(ctx context.Context, deps Dependencies, authz *security.ClientAuthorizer, rawProject, rawWorkDir string) (string, error) {
	proj, err := deps.Workspace.ResolveProject(rawProject)
	if err != nil {
		return "", err
	}
	if proj != "" {
		if err := authorizeProjectID(ctx, authz, proj); err != nil {
			return "", err
		}
	}
	if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, rawWorkDir); err != nil {
		return "", err
	}
	return proj, nil
}

func registerGitWorkflowTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "git_workflow",
		Description: "Strongly-typed control-plane Git workflow tool (reusing control-plane credentials and safe.directory). Read-only actions: status, diff, log, show, branch_list, tag_list, rev_parse. Write-gated actions: clone (URL-free provider+owner+repo, optional background=true), switch, branch_create, branch_delete, add, commit (with git_commit_policy), restore, reset (soft/mixed only), stash, merge, cherry_pick, revert, tag_create, rm, mv, fetch (optional background=true), pull (--no-rebase/--ff-only, optional background=true), push (origin only, no --force, optional background=true). Permanently bans git rebase.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in GitWorkflowInput) (*sdkmcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if action == "" {
			return nil, nil, errcode.New(errcode.InvalidParams, "git_workflow requires non-empty action")
		}
		if !task.IsGitWorkflowReadOnlyAction(action) {
			if err := authorizeWriteAction(ctx, authz, "git_workflow(action="+action+")"); err != nil {
				return nil, nil, err
			}
		}
		//Why: Enforce fail-closed background validation across all git_workflow branches
		// (including action=status, which bypasses RunGitWorkflow) so unsupported actions never silently run sync.
		if in.Background && action != "clone" && action != "fetch" && action != "pull" && action != "push" {
			return nil, nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("git_workflow background=true is only supported for clone, fetch, pull, and push (got %q)", action))
		}
		switch action {
		case "status":
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
				return nil, nil, err
			}
			res, err := deps.Workspace.GitStatus(ctx, in.WorkDir)
			if err != nil {
				if errors.Is(err, exec.ErrNotFound) {
					deps.Tasks.NotifyMissingTool("git_workflow", in.WorkDir, "git", err)
				}
				return nil, nil, err
			}
			deps.Tasks.TouchActivity(in.WorkDir)
			return jsonToolResult(res)
		case "clone":
			return handleGitWorkflowClone(ctx, deps, authz, in)
		default:
			return handleGitWorkflowRepoAction(ctx, deps, authz, action, in)
		}
	})
}

func handleGitWorkflowClone(ctx context.Context, deps Dependencies, authz *security.ClientAuthorizer, in GitWorkflowInput) (*sdkmcp.CallToolResult, any, error) {
	timeout, err := parseOptionalTimeoutSec("timeout_sec", in.TimeoutSec)
	if err != nil {
		return nil, nil, err
	}
	cloneOpts := cloneOptionsFromConfig(deps.Config, task.CloneRepoOptions{
		URL:        in.URL,
		Provider:   in.Provider,
		Host:       in.Host,
		Owner:      in.Owner,
		Repo:       in.Repo,
		Protocol:   in.Protocol,
		Branch:     in.Branch,
		Depth:      in.Depth,
		Timeout:    timeout,
		Background: in.Background,
	})
	if projID, resolveErr := task.ResolveCloneProjectID(cloneOpts); resolveErr != nil {
		return nil, nil, resolveErr
	} else if err := authorizeProjectID(ctx, authz, projID); err != nil {
		return nil, nil, err
	}
	res, err := deps.Tasks.CloneRepoWithOptions(ctx, cloneOpts)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(res)
}

func handleGitWorkflowRepoAction(ctx context.Context, deps Dependencies, authz *security.ClientAuthorizer, action string, in GitWorkflowInput) (*sdkmcp.CallToolResult, any, error) {
	proj, err := resolveAndAuthorizeProjectWorkDir(ctx, deps, authz, in.Project, in.WorkDir)
	if err != nil {
		return nil, nil, err
	}
	res, err := deps.Tasks.RunGitWorkflow(ctx, task.GitWorkflowRequest{
		Action:      action,
		Project:     proj,
		WorkDir:     in.WorkDir,
		TimeoutSec:  in.TimeoutSec,
		Background:  in.Background,
		Ref:         in.Ref,
		BaseRef:     in.BaseRef,
		HeadRef:     in.HeadRef,
		Staged:      in.Staged,
		StatOnly:    in.StatOnly,
		NameOnly:    in.NameOnly,
		Limit:       in.Limit,
		Oneline:     in.Oneline,
		Short:       in.Short,
		Paths:       in.Paths,
		All:         in.All,
		Destination: in.Destination,
		Branch:      in.Branch,
		StartPoint:  in.StartPoint,
		Tag:         in.Tag,
		Message:     in.Message,
		NoFF:        in.NoFF,
		FFOnly:      in.FFOnly,
		Force:       in.Force,
		SetUpstream: in.SetUpstream,
		Tags:        in.Tags,
		Prune:       in.Prune,
		StashAction: in.StashAction,
		StashRef:    in.StashRef,
		ResetMode:   in.ResetMode,
		Commit:      in.Commit,
		NoCommit:    in.NoCommit,
	})
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(res)
}

func registerRunBashTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "run_bash",
		Description: "Run a short bash script synchronously inside a repository (accepts dot-free workspace alias ws_...; routed into DevContainer when configured). Default timeout is 30s (hard cap default 45s to stay within MCP host RPC limits); for commands expected to take >15-20s (clones, installs, builds, long tests), use start_bg instead. Direct invocation of gh or tea is forbidden here; use forge_workflow.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunCommandInput) (*sdkmcp.CallToolResult, any, error) {
		proj, err := resolveAndAuthorizeProjectWorkDir(ctx, deps, authz, in.Project, in.WorkDir)
		if err != nil {
			return nil, nil, err
		}
		timeout, err := parseOptionalTimeoutSec("timeout_sec", in.TimeoutSec)
		if err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.RunBash(ctx, proj, in.WorkDir, in.Script, timeout)
		if err != nil {
			return nil, nil, err
		}
		return syncCommandToolResult(ctx, res, maxSyncTimeoutFromDeps(deps), authz)
	})
}

func registerRunPythonTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "run_python",
		Description: "Run a short Python 3 script synchronously on the control plane (always outside DevContainer; accepts dot-free workspace alias ws_...). Default timeout is 30s (hard cap default 45s); use start_bg for operations expected to take >15-20s.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunCommandInput) (*sdkmcp.CallToolResult, any, error) {
		proj, err := resolveAndAuthorizeProjectWorkDir(ctx, deps, authz, in.Project, in.WorkDir)
		if err != nil {
			return nil, nil, err
		}
		timeout, err := parseOptionalTimeoutSec("timeout_sec", in.TimeoutSec)
		if err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.RunPython(ctx, proj, in.WorkDir, in.Script, timeout)
		if err != nil {
			return nil, nil, err
		}
		return syncCommandToolResult(ctx, res, maxSyncTimeoutFromDeps(deps), authz)
	})
}

func registerForgeWorkflowTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "forge_workflow",
		Description: "Unified strongly-typed GitHub (gh) / Gitea (tea) workflow tool (repo-locked, zero raw CLI args). Read-only actions: list_milestones, list_issues, verify_gate, pr_list, pr_view (platform-native JSON cli_output; sets truncated/log_path if inline cap exceeded), pr_checks, issue_view (platform-native JSON cli_output; sets truncated/log_path if inline cap exceeded), run_list, run_view, release_list, release_view, auth_status. Write-gated actions: create_milestone, milestone_edit, milestone_close, create_issue (with structured checkpoints), check_item (tiered evidence verification), create_release (bilingual zh+en release notes), pr_create (with linked-issue PR gate), pr_comment, pr_edit, pr_ready, pr_merge (merge/squash only, no rebase, with full checkpoint PR gate), issue_comment, issue_edit, issue_close, issue_reopen.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ForgeWorkflowInput) (*sdkmcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if !task.IsForgeWorkflowReadOnlyAction(action) {
			if err := authorizeWriteAction(ctx, authz, "forge_workflow(action="+action+")"); err != nil {
				return nil, nil, err
			}
		}
		proj, err := resolveAndAuthorizeProjectWorkDir(ctx, deps, authz, in.Project, in.WorkDir)
		if err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.RunForgeWorkflow(ctx, task.ForgeWorkflowRequest{
			Action:          action,
			Project:         proj,
			WorkDir:         in.WorkDir,
			Platform:        in.Platform,
			Title:           in.Title,
			Description:     in.Description,
			DueOn:           in.DueOn,
			MilestoneNumber: in.MilestoneNumber,
			State:           in.State,
			Limit:           in.Limit,
			Background:      in.Background,
			Scope:           in.Scope,
			Invariants:      in.Invariants,
			Checkpoints:     in.Checkpoints,
			Milestone:       in.Milestone,
			RemoveMilestone: in.RemoveMilestone,
			Labels:          in.Labels,
			IssueNumber:     in.IssueNumber,
			ItemIndex:       in.ItemIndex,
			ItemMatch:       in.ItemMatch,
			EvidenceID:      in.EvidenceID,
			Note:            in.Note,
			EvidenceSource:  in.EvidenceSource,
			Tag:             in.Tag,
			Target:          in.Target,
			Draft:           in.Draft,
			Prerelease:      in.Prerelease,
			DryRun:          in.DryRun,
			ZH:              in.ZH,
			EN:              in.EN,
			PRNumber:        in.PRNumber,
			Body:            in.Body,
			Base:            in.Base,
			Head:            in.Head,
			AddLabels:       in.AddLabels,
			RemoveLabels:    in.RemoveLabels,
			MergeMethod:     in.MergeMethod,
			DeleteBranch:    in.DeleteBranch,
			Reason:          in.Reason,
			DuplicateOf:     in.DuplicateOf,
			Branch:          in.Branch,
			Workflow:        in.Workflow,
			RunID:           in.RunID,
			LogFailed:       in.LogFailed,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})
}

func registerStartBGTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "start_bg",
		Description: "Start a long-running shell command in the background inside a repository (accepts dot-free workspace alias ws_...) with its own process group and persistent log file. Use for operations expected to take >15-20s. Completion alerts for shell/bg tasks default to notifications.min_bg_duration (30s); pass notify=true to force alerts for shorter tasks or notify=false to suppress them. Direct invocation of gh or tea is forbidden here; use forge_workflow.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in StartBGInput) (*sdkmcp.CallToolResult, any, error) {
		proj, err := resolveAndAuthorizeProjectWorkDir(ctx, deps, authz, in.Project, in.WorkDir)
		if err != nil {
			return nil, nil, err
		}
		timeout, err := parseOptionalTimeoutSec("timeout_sec", in.TimeoutSec)
		if err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.StartBGWithOptions(proj, in.WorkDir, in.Command, timeout, task.StartBGOptions{
			Notify: in.Notify,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})
}

func registerBGTaskTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "bg_task",
		Description: "Inspect, wait/poll, read/search logs, or terminate background tasks. Use action=list to list tracked tasks (with total_bytes); action=wait to wait up to wait_timeout_sec (defaults to server execution.default_bg_wait_timeout [25s], smoothly clamped to execution.max_bg_wait_timeout [60s] and optional per-client max_bg_wait_timeout; set wait_timeout_sec=0 for immediate non-blocking poll; emits MCP notifications/progress heartbeats when a progressToken is supplied) and read incremental output (offset/max_bytes), tail output (tail_bytes), or compact review/subagent summaries (output_mode=summary|rendered stripping thinking_delta JSONL noise), returning total_bytes and next_offset (strips ANSI/CR by default unless raw_output=true); action=read_log to read (offset/max_bytes or tail_bytes) or regex-search (pattern, context_lines, max_matches) a tracked bg-* task log or spilled cli-*/sync-*/clone-* log by ID/log_id (respects project RBAC and refuses symlinks); action=kill to terminate a running task and its process group (requires write capability).",
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest, in BGTaskInput) (*sdkmcp.CallToolResult, any, error) {
		switch strings.ToLower(strings.TrimSpace(in.Action)) {
		case "list":
			tasks := deps.Tasks.ListBG()
			filtered := make([]task.BGTaskInfo, 0, len(tasks))
			for _, item := range tasks {
				if taskVisibleToClientInfo(ctx, authz, item) {
					filtered = append(filtered, item)
				}
			}
			return jsonToolResult(map[string]any{"tasks": filtered})
		case "wait":
			return handleBGTaskWait(ctx, req, deps, authz, in)
		case "read_log":
			return handleBGTaskReadLog(ctx, deps, authz, in)
		case "kill":
			if err := authorizeWriteAction(ctx, authz, "bg_task(action=kill)"); err != nil {
				return nil, nil, err
			}
			authFn := func(info task.BGTaskInfo) error {
				return authorizeBGTaskInfo(ctx, authz, info)
			}
			res, err := deps.Tasks.KillBGAuthorizedInfo(in.ID, authFn)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)
		default:
			return nil, nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("invalid bg_task action %q (must be list, wait, read_log, or kill)", in.Action))
		}
	})
}

func handleBGTaskWait(ctx context.Context, req *sdkmcp.CallToolRequest, deps Dependencies, authz *security.ClientAuthorizer, in BGTaskInput) (*sdkmcp.CallToolResult, any, error) {
	authFn := func(info task.BGTaskInfo) error {
		return authorizeBGTaskInfo(ctx, authz, info)
	}
	var (
		res     *task.PollResult
		err     error
		waitDur time.Duration
	)
	if in.WaitTimeoutSec != nil {
		waitDur, err = parseOptionalTimeoutSec("wait_timeout_sec", *in.WaitTimeoutSec)
		if err != nil {
			return nil, nil, err
		}
	}
	outputMode := task.BGOutputMode(in.OutputMode)
	if in.WaitTimeoutSec != nil && *in.WaitTimeoutSec == 0 {
		res, err = deps.Tasks.PollBGWithOptions(in.ID, in.Offset, in.MaxBytes, task.WaitBGOptions{
			AuthorizeInfo: authFn,
			TailBytes:     in.TailBytes,
			OutputMode:    outputMode,
			RawOutput:     in.RawOutput,
		})
	} else {
		opts := task.WaitBGOptions{
			WaitTimeout:     waitDur,
			MaxWaitOverride: authz.MaxBGWaitTimeout(ctx),
			AuthorizeInfo:   authFn,
			TailBytes:       in.TailBytes,
			OutputMode:      outputMode,
			RawOutput:       in.RawOutput,
		}
		var progressToken any
		if req != nil && req.Params != nil {
			progressToken = req.Params.GetProgressToken()
		}
		if progressToken != nil && req != nil && req.Session != nil {
			opts.OnProgress = func(notifyParentCtx context.Context, ev task.WaitProgressEvent) {
				remaining := ev.WaitLimit - ev.Elapsed
				if remaining <= 0 {
					return
				}
				timeout := 2 * time.Second
				if remaining < timeout {
					timeout = remaining
				}
				notifyCtx, cancel := context.WithTimeout(notifyParentCtx, timeout)
				defer cancel()
				_ = req.Session.NotifyProgress(notifyCtx, &sdkmcp.ProgressNotificationParams{
					ProgressToken: progressToken,
					Progress:      ev.Elapsed.Seconds(),
					Total:         ev.WaitLimit.Seconds(),
					Message:       fmt.Sprintf("waiting for %s (%s, %.0fs/%.0fs)", ev.TaskID, ev.Status, ev.Elapsed.Seconds(), ev.WaitLimit.Seconds()),
				})
			}
		}
		res, err = deps.Tasks.WaitBGWithOptions(ctx, in.ID, in.Offset, in.MaxBytes, opts)
	}
	if err != nil {
		return nil, nil, err
	}
	if !in.RawOutput {
		res.Output = security.CleanTerminalOutput(res.Output)
	}
	return jsonToolResult(res)
}

func handleBGTaskReadLog(ctx context.Context, deps Dependencies, authz *security.ClientAuthorizer, in BGTaskInput) (*sdkmcp.CallToolResult, any, error) {
	authFn := func(info task.BGTaskInfo) error {
		return authorizeBGTaskInfo(ctx, authz, info)
	}
	res, err := deps.Tasks.ReadLog(in.ID, task.ReadLogOptions{
		Offset:        in.Offset,
		MaxBytes:      in.MaxBytes,
		TailBytes:     in.TailBytes,
		Pattern:       in.Pattern,
		ContextLines:  in.ContextLines,
		MaxMatches:    in.MaxMatches,
		RawOutput:     in.RawOutput,
		AuthorizeInfo: authFn,
	})
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(res)
}

func registerRuntimeOpsTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, assetsCfg config.AssetsConfig) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "runtime_ops",
		Description: "Remote control-plane self-observability and safe whitelisted garbage collection. Use action=diagnostics (read-only) to inspect cgroup v2/v1 PIDs/CPU/memory watermarks, goroutines, zombies, task logs, orphan review worktrees, and sidecar health. Use action=gc (write-gated, dry_run defaults to true) to preview or reclaim idle_devcontainers, orphan_review_worktrees, expired_logs, or docker_dangling.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RuntimeOpsInput) (*sdkmcp.CallToolResult, any, error) {
		switch strings.ToLower(strings.TrimSpace(in.Action)) {
		case "diagnostics":
			if authz.TrustMode() == security.TrustMultiClient && authz.HasProjectRestriction(ctx) {
				clientID := security.OAuthClientIDFromContext(ctx)
				markAuditDenied(ctx)
				return nil, nil, fmt.Errorf("%w: client %q has allowed_projects restrictions and cannot run global runtime_ops(action=diagnostics)", errAccessDenied, clientID)
			}
			opts := task.DiagnosticsOptions{
				HasRcloneSync: strings.TrimSpace(assetsCfg.SyncURL) != "" || strings.TrimSpace(assetsCfg.OutboxSyncURL) != "",
			}
			if deps.Preview != nil {
				opts.CheckPreview = deps.Preview.Ping
			}
			res := deps.Tasks.CollectRuntimeDiagnostics(ctx, opts)
			return jsonToolResult(res)
		case "gc":
			if err := authorizeWriteAction(ctx, authz, "runtime_ops(action=gc)"); err != nil {
				return nil, nil, err
			}
			if authz.TrustMode() == security.TrustMultiClient && authz.HasProjectRestriction(ctx) {
				clientID := security.OAuthClientIDFromContext(ctx)
				markAuditDenied(ctx)
				return nil, nil, fmt.Errorf("%w: client %q has allowed_projects restrictions and cannot run global runtime_ops(action=gc)", errAccessDenied, clientID)
			}
			dryRun := true
			if in.DryRun != nil {
				dryRun = *in.DryRun
			}
			var idleTTL time.Duration
			if deps.Config != nil {
				idleTTL = deps.Config.Runtime.DevContainerIdleTTL.Duration
			}
			res, err := deps.Tasks.RunRuntimeGC(ctx, in.Scopes, dryRun, idleTTL)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)
		default:
			return nil, nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("invalid runtime_ops action %q (must be diagnostics or gc)", in.Action))
		}
	})
}

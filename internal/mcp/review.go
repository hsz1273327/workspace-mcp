package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
)

type ReviewCodeInput struct {
	Mode              string   `json:"mode,omitempty" jsonschema:"Review mode: \"diff\" (default; branch/working-tree changes), \"full\" (full-repo or subtree audit), \"security\" (exploitable security audit suppressing non-security style Nits), or \"arch\" (architecture and trade-off review focusing on module boundaries, single-canonical external contracts, and cross-boundary invariants; auto-applies a design-branch scope fence on design/* branches)"`
	Project           string   `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical <host>/<owner>/<repo> project ID; auto-derived from work_dir if omitted"`
	WorkDir           string   `json:"work_dir,omitempty" jsonschema:"Repository directory using dot-free workspace alias (ws_...) or canonical <host>/<owner>/<repo> (defaults to project if omitted)"`
	BaseRef           string   `json:"base_ref,omitempty" jsonschema:"Optional base branch or commit ref to compare against (e.g. master or main)"`
	HeadRef           string   `json:"head_ref,omitempty" jsonschema:"Optional feature/PR branch or commit ref to review in an isolated detached worktree (omitted reviews the current working tree / HEAD)"`
	Paths             []string `json:"paths,omitempty" jsonschema:"Optional repository-relative path filters to scope the review"`
	ExcludePaths      []string `json:"exclude_paths,omitempty" jsonschema:"Optional repository-relative path or glob exclusions (no traversal, absolute paths, or .git metadata)"`
	ExcludeCategories []string `json:"exclude_categories,omitempty" jsonschema:"Optional finding category tokens to suppress (e.g. style, naming, docs)"`
	MinSeverity       string   `json:"min_severity,omitempty" jsonschema:"Optional minimum finding severity to report: \"nit\", \"medium\", or \"blocker\""`
	SerialModules     bool     `json:"serial_modules,omitempty" jsonschema:"When true, partition review target files (diff, full, security, or arch) into deterministic module-directory shards executed serially (one isolated pi process per shard) and return one aggregated report and notification."`
	Focus             string   `json:"focus,omitempty" jsonschema:"Optional short review focus hint (e.g. concurrency, auth, migrations); the full review prompt is built into workspace-mcp"`
	Fetch             bool     `json:"fetch,omitempty" jsonschema:"Fetch base_ref/head_ref from origin before creating the isolated review worktree (default false)"`
	Model             string   `json:"model,omitempty" jsonschema:"Optional model override for this review run"`
	Title             string   `json:"title,omitempty" jsonschema:"Optional short task label (e.g. 'PR #89 diff review') included in bg_task(action=list) and completion notifications for self-describing async wake-ups"`
	Provider          string   `json:"provider,omitempty" jsonschema:"Optional provider override for this review run"`
	TimeoutSec        int      `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds (defaults to subagent.default_timeout, default 1800s; bounded by subagent.max_timeout, default 3600s). With serial_modules=true, applies per shard (total task deadline is timeout_sec * shard_count, bounded by execution.max_bg_timeout)."`
}

// ReviewHTTPRequest is the JSON request body accepted by optional POST /v1/review for CI integration.
type ReviewHTTPRequest struct {
	Mode              string   `json:"mode,omitempty"`
	Project           string   `json:"project,omitempty"`
	RepoURL           string   `json:"repo_url,omitempty"`
	BaseRef           string   `json:"base_ref,omitempty"`
	HeadRef           string   `json:"head_ref,omitempty"`
	Paths             []string `json:"paths,omitempty"`
	ExcludePaths      []string `json:"exclude_paths,omitempty"`
	ExcludeCategories []string `json:"exclude_categories,omitempty"`
	MinSeverity       string   `json:"min_severity,omitempty"`
	Focus             string   `json:"focus,omitempty"`
	Fetch             *bool    `json:"fetch,omitempty"`
	Model             string   `json:"model,omitempty"`
	Provider          string   `json:"provider,omitempty"`
	TimeoutSec        int      `json:"timeout_sec,omitempty"`
}

func registerReviewCodeTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	if deps.Subagent == nil || deps.Config == nil || !deps.Config.Sideload.Subagent.ReviewEnabled {
		return
	}

	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        security.ToolReviewCode,
		Description: "Run an independent, strict read-only code review asynchronously using the sideloaded subagent (pi --tools read,grep,find,ls) with workspace-mcp's review prompts (configurable diff/full prompts and built-in security/arch prompts, plus optional exclude_paths/exclude_categories/min_severity filters and serial_modules deterministic module-directory serial sharding). Always returns immediately with a task_id (never blocks the caller session); monitor via bg_task(action=wait|list|kill) or rely on the completion notification (which includes the parsed review summary).",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input ReviewCodeInput) (*sdkmcp.CallToolResult, any, error) {
		target := strings.TrimSpace(input.WorkDir)
		if target == "" {
			target = strings.TrimSpace(input.Project)
		}
		if target == "" {
			return nil, nil, errors.New("either work_dir or project is required")
		}

		projectID, repoRoot, err := deps.Workspace.ResolveRepoRoot(target)
		if err != nil {
			return nil, nil, err
		}
		if explicitProj := strings.TrimSpace(input.Project); explicitProj != "" && strings.TrimSpace(input.WorkDir) != "" {
			explicitID, _, projErr := deps.Workspace.ResolveRepoRoot(explicitProj)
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
		if _, statErr := os.Stat(repoRoot); statErr != nil {
			return nil, nil, fmt.Errorf("repository %q is not present locally: %w", projectID, statErr)
		}
		//Why: Hold the exclusive repo write lock during PrepareReview (git fetch/worktree add).
		// If PrepareReview produces an isolated detached worktree, downgrade atomically to a
		// non-exclusive read slot so concurrent writers are not blocked; otherwise retain the
		// exclusive write lock until review completion so the live working tree cannot be mutated.
		downgradeToRead, releaseAll, lockErr := deps.Tasks.BeginRepoWriteActivityWithHandoff(ctx, projectID)
		if lockErr != nil {
			return nil, nil, lockErr
		}
		handedOff := false
		defer func() {
			if !handedOff {
				releaseAll()
			}
		}()

		var regWT func(string) func()
		if deps.Tasks != nil {
			regWT = deps.Tasks.RegisterActiveReviewWorktree
		}
		prepOpts := subagent.ReviewPrepareOptions{
			Mode:              input.Mode,
			Project:           projectID,
			RepoRoot:          repoRoot,
			BaseRef:           input.BaseRef,
			HeadRef:           input.HeadRef,
			Paths:             input.Paths,
			ExcludePaths:      input.ExcludePaths,
			ExcludeCategories: input.ExcludeCategories,
			MinSeverity:       input.MinSeverity,
			Focus:             input.Focus,
			Fetch:             input.Fetch,
			Git:               deps.Tasks,
			RegisterWorktree:  regWT,
		}
		prepReview, err := deps.Subagent.PrepareReview(ctx, prepOpts)
		if err != nil {
			return nil, nil, err
		}

		title := sanitizeOneLineTitle(input.Title)
		subCfg := deps.Subagent.Config()
		timeout, err := parseOptionalTimeoutSec("timeout_sec", input.TimeoutSec)
		if err != nil {
			prepReview.Cleanup()
			return nil, nil, err
		}
		if timeout <= 0 {
			timeout = subCfg.DefaultTimeout.Duration
		}
		if subCfg.MaxTimeout.Duration > 0 && timeout > subCfg.MaxTimeout.Duration {
			timeout = subCfg.MaxTimeout.Duration
		}
		//Why: Only downgrade when reviewing an isolated worktree; non-isolated reviews read
		// the live working tree directly and must keep the exclusive repo write lock until
		// OnComplete calls releaseAll().
		if prepReview.Isolated {
			downgradeToRead()
		}
		var (
			bgInfo *task.BGTaskInfo
			bgErr  error
		)
		if input.SerialModules {
			//Why: Run target-file discovery and shard planning inside the async in-process
			// background task so review_code always returns task_id immediately without
			// blocking the MCP request on git inventory calls.
			bgInfo, bgErr = startSerialShardedReview(deps, prepReview, prepOpts, releaseAll, title, input.Model, input.Provider, timeout)
		} else {
			bgInfo, bgErr = startBackgroundReview(deps, prepReview, releaseAll, title, input.Model, input.Provider, timeout)
		}
		if bgErr != nil {
			prepReview.Cleanup()
			return nil, nil, bgErr
		}
		handedOff = true
		notifChannels, tasksURL, asyncHint := buildAsyncHint(deps.Config, "Review")
		resp := map[string]any{
			"task_id":       bgInfo.ID,
			"mode":          prepReview.Mode,
			"project":       projectID,
			"base_ref":      prepReview.BaseRef,
			"head_ref":      prepReview.HeadRef,
			"isolated":      prepReview.Isolated,
			"status":        bgInfo.Status,
			"log_path":      bgInfo.LogPath,
			"notifications": notifChannels,
			"async_hint":    asyncHint,
		}
		if bgInfo.HeadSHA != "" {
			resp["head_sha"] = bgInfo.HeadSHA
		}
		if tasksURL != "" {
			resp["tasks_url"] = tasksURL
		}
		if input.SerialModules {
			resp["serial_modules"] = true
		}
		if title != "" {
			resp["title"] = title
		}
		if bgInfo.WorkflowGuidance != "" {
			resp["workflow_guidance"] = bgInfo.WorkflowGuidance
		}
		return jsonToolResult(resp)
	})
}

func reviewModeGuidance(deps Dependencies, prep *subagent.PreparedReview) string {
	//Why: Surface opt-in mode-specific soft guardrails only when explicitly
	// enabled on the task manager (single source of truth shared with git_workflow)
	// while keeping review findings isolated from workflow_guidance.
	if deps.Tasks == nil || !deps.Tasks.WorkflowGuidanceEnabled() || prep == nil {
		return ""
	}
	var parts []string
	switch prep.Mode {
	case subagent.ReviewModeArch:
		parts = append(parts, workflow.BuildArchReviewGuidance(prep.BranchPhase))
	case subagent.ReviewModeFull:
		parts = append(parts, workflow.BuildFullReviewGuidance(prep.BranchPhase))
	}
	//Why: Count only diff and full review modes per (project, branch) so
	// security/arch checks do not skew the periodic lesson-summary cadence.
	if prep.Mode == subagent.ReviewModeDiff || prep.Mode == subagent.ReviewModeFull {
		if _, remind := deps.Tasks.RecordReviewRound(prep.Project, prep.BranchName); remind {
			parts = append(parts, workflow.ReviewLessonReminderGuidance)
		}
	}
	return strings.Join(parts, " ")
}

func formatBackgroundReviewLabel(prepReview *subagent.PreparedReview, title string) string {
	if title != "" {
		return fmt.Sprintf("review_code[%s]: %s (%s)", prepReview.Mode, title, prepReview.Project)
	}
	//Why: full mode ignores base_ref (no diff range) but still isolates head_ref in a detached
	// worktree, so keep head_ref in the task label to distinguish concurrent full audits.
	baseRef := prepReview.BaseRef
	if prepReview.Mode == subagent.ReviewModeFull {
		baseRef = ""
	}
	switch {
	case baseRef != "" && prepReview.HeadRef != "":
		return fmt.Sprintf("review_code[%s] (%s %s...%s)", prepReview.Mode, prepReview.Project, baseRef, prepReview.HeadRef)
	case baseRef != "":
		return fmt.Sprintf("review_code[%s] (%s base=%s)", prepReview.Mode, prepReview.Project, baseRef)
	case prepReview.HeadRef != "":
		return fmt.Sprintf("review_code[%s] (%s head=%s)", prepReview.Mode, prepReview.Project, prepReview.HeadRef)
	default:
		return fmt.Sprintf("review_code[%s] (%s)", prepReview.Mode, prepReview.Project)
	}
}

func subagentLogCompactorWrapper(deps Dependencies) func(dst io.Writer) task.WriteFlusher {
	if deps.Subagent == nil {
		return nil
	}
	//Why: Preserve raw unfiltered JSONL streams only when logging.level is "debug";
	// production modes compact streaming deltas and duplicated snapshots before disk persistence.
	preserveRaw := deps.Config != nil && strings.EqualFold(strings.TrimSpace(deps.Config.Logging.Level), "debug")
	if preserveRaw {
		return nil
	}
	return func(dst io.Writer) task.WriteFlusher {
		//Why: Explicitly convert nil *StreamLogCompactor to untyped nil interface
		// so supervisor never invokes Flush() on a typed-nil WriteFlusher.
		if c := deps.Subagent.NewLogCompactor(dst, false); c != nil {
			return c
		}
		return nil
	}
}

func startBackgroundReview(deps Dependencies, prepReview *subagent.PreparedReview, onRelease func(), title, model, provider string, timeout time.Duration) (*task.BGTaskInfo, error) {
	var prepCmd *subagent.PreparedCommand
	label := formatBackgroundReviewLabel(prepReview, title)

	return deps.Tasks.StartExternalBG(task.ExternalBGOptions{
		IDPrefix:             "rev",
		Project:              prepReview.Project,
		RepoRoot:             prepReview.RepoRoot,
		WorkDir:              prepReview.ReviewWorkDir,
		CommandLabel:         label,
		HeadSHA:              prepReview.HeadSHA,
		WorkflowGuidanceFn:   func() string { return reviewModeGuidance(deps, prepReview) },
		ReadOnly:             prepReview.Isolated,
		AllowDuringRepoWrite: !prepReview.Isolated,
		Timeout:              timeout,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			pc, err := deps.Subagent.PrepareCommand(taskCtx, subagent.RunRequest{
				Mode:     subagent.ModeReview,
				WorkDir:  prepReview.ReviewWorkDir,
				Prompt:   prepReview.Prompt,
				Model:    model,
				Provider: provider,
			})
			if err != nil {
				return nil, nil, err
			}
			prepCmd = pc
			return pc.Cmd, pc.Cancel, nil
		},
		Redact:        deps.Subagent.RedactSecrets,
		RedactMaxLen:  deps.Subagent.RedactMaxLen(),
		WrapOutput:    subagentLogCompactorWrapper(deps),
		FormatSummary: deps.Subagent.FormatSummary,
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
			if prepCmd != nil {
				prepCmd.Release()
			}
			prepReview.Cleanup()
			if onRelease != nil {
				onRelease()
			}
		},
	})
}

// Why: serial_modules runs one isolated pi process per shard; treat timeout as the
// per-shard budget and scale the outer in-process task deadline by shard count
// (StartInProcessBG clamps the total to execution.max_bg_timeout, default 4h).
func serialShardedTotalTimeout(perShard time.Duration, shardCount int) time.Duration {
	if perShard <= 0 || shardCount <= 1 {
		return perShard
	}
	if perShard > time.Duration(math.MaxInt64)/time.Duration(shardCount) {
		return time.Duration(math.MaxInt64)
	}
	return perShard * time.Duration(shardCount)
}

func startSerialShardedReview(
	deps Dependencies,
	base *subagent.PreparedReview,
	prepOpts subagent.ReviewPrepareOptions,
	onRelease func(),
	title, model, provider string,
	timeout time.Duration,
) (*task.BGTaskInfo, error) {
	//Why: Capture the server-generated final report directly instead of scanning
	// raw output for a delimiter, so model output inside a shard cannot spoof a
	// delimiter and hijack the cached summary or notification tail.
	var capturedSummary atomic.Value
	label := fmt.Sprintf("%s [serial_modules]", formatBackgroundReviewLabel(base, title))
	return deps.Tasks.StartInProcessBG(task.InProcessBGOptions{
		IDPrefix:             "rev",
		Project:              base.Project,
		RepoRoot:             base.RepoRoot,
		WorkDir:              base.ReviewWorkDir,
		CommandLabel:         label,
		HeadSHA:              base.HeadSHA,
		WorkflowGuidanceFn:   func() string { return reviewModeGuidance(deps, base) },
		ReadOnly:             base.Isolated,
		AllowDuringRepoWrite: !base.Isolated,
		//Why: Shard count is discovered asynchronously inside Run; clamp outer task
		// lifetime to execution.max_bg_timeout here and enforce per-shard and scaled
		// serial deadlines inside Run once shards are known.
		Timeout:      time.Duration(math.MaxInt64),
		Redact:       deps.Subagent.RedactSecrets,
		RedactMaxLen: deps.Subagent.RedactMaxLen(),
		FormatSummary: func(raw []byte) string {
			if v, ok := capturedSummary.Load().(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
			return strings.TrimSpace(string(raw))
		},
		Run: func(taskCtx context.Context, out io.Writer) (int, error) {
			runStart := time.Now()
			collectCtx, cancelCollect := context.WithTimeout(taskCtx, 60*time.Second)
			files, listErr := deps.Subagent.CollectReviewTargetFiles(collectCtx, base, prepOpts)
			cancelCollect()
			if listErr != nil {
				_, _ = fmt.Fprintf(out, "Sharded review failed during target file discovery: %v\n", listErr)
				return 1, listErr
			}
			shards := subagent.PlanReviewShards(files)
			if len(shards) <= 1 {
				//Why: Single-module or empty shard plans run once with the prepared review
				// directly under the single-review timeout budget.
				res, runErr := deps.Subagent.RunReview(taskCtx, base, model, provider, timeout)
				if runErr != nil {
					_, _ = fmt.Fprintf(out, "Review failed: %v\n", runErr)
					return 1, runErr
				}
				body := strings.TrimSpace(res.FinalText)
				if body == "" && strings.TrimSpace(res.ErrorMessage) != "" {
					body = strings.TrimSpace(res.ErrorMessage)
				}
				if body != "" {
					//Why: Bound retained single-shard fallback summary to DefaultMaxShardedReportBytes
					// so retained BG task summaries stay within the same memory ceiling as multi-shard runs.
					bounded := subagent.BoundShardFinalText(body, subagent.DefaultMaxShardedReportBytes)
					capturedSummary.Store(bounded)
					if _, err := io.WriteString(out, bounded+"\n"); err != nil {
						return 1, err
					}
				}
				if res.TimedOut {
					return 1, context.DeadlineExceeded
				}
				if res.ExitCode != 0 || strings.EqualFold(strings.TrimSpace(res.StopReason), "error") {
					code := res.ExitCode
					if code == 0 {
						code = 1
					}
					msg := strings.TrimSpace(res.ErrorMessage)
					if msg == "" {
						msg = "review failed"
					}
					return code, errors.New(msg)
				}
				//Why: Match multi-shard verdict semantics so a single-shard fallback
				// returning INCOMPLETE or an unparseable/empty verdict does not silently
				// report BGStatusCompleted.
				switch verdict := subagent.ParseReviewVerdict(res.FinalText); verdict {
				case "APPROVE", "COMMENT", "REQUEST_CHANGES":
				default:
					return 1, fmt.Errorf("review returned incomplete verdict %q", verdict)
				}
				return 0, nil
			}

			serialCtx := taskCtx
			var cancelSerial context.CancelFunc
			if totalBudget := serialShardedTotalTimeout(timeout, len(shards)); totalBudget > 0 {
				//Why: Account for target discovery elapsed time so total discovery + shard
				// execution stays bounded by timeout_sec * shard_count.
				remaining := totalBudget - time.Since(runStart)
				if remaining <= 0 {
					remaining = time.Nanosecond
				}
				serialCtx, cancelSerial = context.WithTimeout(taskCtx, remaining)
				defer cancelSerial()
			}
			outcomes := make([]subagent.ReviewShardOutcome, 0, len(shards))
			remainingTextBudget := subagent.DefaultMaxShardedReportBytes
			for _, shard := range shards {
				if err := serialCtx.Err(); err != nil {
					var cancelMsg string
					errBudget := subagent.DefaultMaxShardErrorMessageBytes
					if remainingTextBudget < errBudget {
						errBudget = remainingTextBudget
					}
					if errBudget > 0 {
						cancelMsg = subagent.BoundShardErrorMessage(err.Error(), errBudget)
						remainingTextBudget -= len(cancelMsg)
					}
					outcomes = append(outcomes, subagent.ReviewShardOutcome{
						Shard:        shard,
						Status:       "cancelled",
						Verdict:      "UNKNOWN",
						ExitCode:     -1,
						ErrorMessage: cancelMsg,
					})
					continue
				}
				shardPrep := deps.Subagent.PrepareShardReview(serialCtx, base, shard, prepOpts)
				safeMod := subagent.SanitizeModuleDisplay(shard.Module)
				_, _ = fmt.Fprintf(out, "[serial_modules] shard %d/%d starting: %s (%d files)\n", shard.Index, shard.Total, safeMod, len(shard.Files))
				shardTimeout := timeout
				if deadline, ok := serialCtx.Deadline(); ok {
					if rem := time.Until(deadline); rem > 0 && (shardTimeout <= 0 || rem < shardTimeout) {
						shardTimeout = rem
					}
				}
				shardStart := time.Now()
				res, runErr := deps.Subagent.RunReview(serialCtx, shardPrep, model, provider, shardTimeout)
				shardElapsedMs := time.Since(shardStart).Milliseconds()
				outcome := subagent.ReviewShardOutcome{Shard: shard, Verdict: "UNKNOWN", DurationMs: shardElapsedMs}
				if runErr != nil {
					outcome.ExitCode = -1
					errBudget := subagent.DefaultMaxShardErrorMessageBytes
					if remainingTextBudget < errBudget {
						errBudget = remainingTextBudget
					}
					if errBudget > 0 {
						outcome.ErrorMessage = subagent.BoundShardErrorMessage(runErr.Error(), errBudget)
						remainingTextBudget -= len(outcome.ErrorMessage)
					}
					if errors.Is(runErr, context.DeadlineExceeded) {
						//Why: Engine.Run can surface a pre-start or PrepareCommand deadline
						// via runErr instead of res.TimedOut; classify it as timed_out so
						// the shard table and terminal BG status accurately report timeout.
						outcome.TimedOut = true
						outcome.Status = "timed_out"
					} else {
						outcome.Status = "failed"
					}
				} else {
					outcome.ExitCode = res.ExitCode
					if res.DurationMs > 0 {
						outcome.DurationMs = res.DurationMs
					}
					outcome.TimedOut = res.TimedOut
					if res.ErrorMessage != "" {
						errBudget := subagent.DefaultMaxShardErrorMessageBytes
						if remainingTextBudget < errBudget {
							errBudget = remainingTextBudget
						}
						if errBudget > 0 {
							outcome.ErrorMessage = subagent.BoundShardErrorMessage(res.ErrorMessage, errBudget)
							remainingTextBudget -= len(outcome.ErrorMessage)
						}
					}
					outcome.StopReason = res.StopReason
					//Why: Parse the verdict from full shard text first, then bound
					// retained FinalText both per-shard and across all shards so
					// multi-shard runs stay strictly memory-bounded.
					outcome.Verdict = subagent.ParseReviewVerdict(res.FinalText)
					if remainingTextBudget > 0 {
						shardBudget := subagent.DefaultMaxShardFinalTextBytes
						if remainingTextBudget < shardBudget {
							shardBudget = remainingTextBudget
						}
						outcome.FinalText = subagent.BoundShardFinalText(res.FinalText, shardBudget)
						remainingTextBudget -= len(outcome.FinalText)
						if remainingTextBudget < 0 {
							remainingTextBudget = 0
						}
					} else if strings.TrimSpace(res.FinalText) != "" {
						outcome.FinalText = "... [shard output omitted to stay within aggregated report budget]"
					}
					switch {
					case res.TimedOut:
						outcome.Status = "timed_out"
					case res.ExitCode != 0 || strings.EqualFold(strings.TrimSpace(res.StopReason), "error"):
						outcome.Status = "failed"
					default:
						outcome.Status = "completed"
					}
				}
				_, _ = fmt.Fprintf(out, "[serial_modules] shard %d/%d finished: %s status=%s verdict=%s (%.1fs)\n", shard.Index, shard.Total, safeMod, outcome.Status, outcome.Verdict, float64(outcome.DurationMs)/1000.0)
				outcomes = append(outcomes, outcome)
			}
			verdict := subagent.AggregateReviewVerdict(outcomes)
			report := subagent.FormatShardedReviewReport(verdict, outcomes)
			capturedSummary.Store(report)
			if _, err := io.WriteString(out, "\n"+report); err != nil {
				return 1, err
			}
			if verdict == "INCOMPLETE" || subagent.HasIncompleteReviewShards(outcomes) {
				if err := serialCtx.Err(); err != nil {
					return 1, err
				}
				for _, o := range outcomes {
					if o.TimedOut {
						return 1, fmt.Errorf("sharded review timed out: %w", context.DeadlineExceeded)
					}
				}
				return 1, errors.New("sharded review incomplete")
			}
			return 0, nil
		},
		OnComplete: func(_ task.BGStatus) {
			base.Cleanup()
			if onRelease != nil {
				onRelease()
			}
		},
	})
}

// reviewHTTPOnSlotAcquired is an optional test hook invoked right after a /v1/review request acquires a concurrency slot.
var reviewHTTPOnSlotAcquired func()

// NewReviewHTTPHandler constructs the optional standalone POST /v1/review HTTP handler
// protected by an independent constant-time Bearer token from subagent.review_http.bearer_token_env.
// Designed for GitHub Actions / Gitea Actions CI integration: callers pass project/repo_url +
// base_ref/head_ref (never raw diffs); workspace-mcp clones/fetches as needed, creates an isolated
// worktree, and runs read-only pi with its built-in review prompt.

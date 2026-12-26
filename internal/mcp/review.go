package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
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

const (
	maxReviewHTTPBodyBytes           = 64 * 1024 // 64 KiB; requests pass repo/branch metadata, never raw diffs
	defaultReviewHTTPMaxConcurrent   = 2
	defaultReviewHTTPRateLimitPerMin = 10
	reviewHTTPRateWindow             = time.Minute
	maxReviewHTTPRateTrackedIPs      = 1024
)

type reviewHTTPRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string][]time.Time
}

func newReviewHTTPRateLimiter(limit int, window time.Duration) *reviewHTTPRateLimiter {
	return &reviewHTTPRateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string][]time.Time),
	}
}

func (rl *reviewHTTPRateLimiter) Allow(ip string, now time.Time) bool {
	if rl == nil || rl.limit <= 0 {
		return true
	}
	cutoff := now.Add(-rl.window)
	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Prune expired buckets when map grows large.
	if len(rl.entries) >= maxReviewHTTPRateTrackedIPs {
		for k, ts := range rl.entries {
			kept := ts[:0]
			for _, t := range ts {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(rl.entries, k)
			} else {
				rl.entries[k] = kept
			}
		}
		if _, exists := rl.entries[ip]; !exists && len(rl.entries) >= maxReviewHTTPRateTrackedIPs {
			evictReviewOldestBucket(rl.entries)
		}
	}

	hist := rl.entries[ip]
	kept := hist[:0]
	for _, t := range hist {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.limit {
		rl.entries[ip] = kept
		return false
	}
	kept = append(kept, now)
	rl.entries[ip] = kept
	return true
}

// evictReviewOldestBucket deletes the single bucket whose most recent request is
// oldest, so spoofed/many-IP traffic cannot permanently 429 new legitimate IPs.
func evictReviewOldestBucket(entries map[string][]time.Time) {
	var oldestIP string
	var oldestTime time.Time
	first := true
	for ip, list := range entries {
		var latest time.Time
		if len(list) > 0 {
			latest = list[len(list)-1]
		}
		if first || latest.Before(oldestTime) {
			oldestIP = ip
			oldestTime = latest
			first = false
		}
	}
	if !first {
		delete(entries, oldestIP)
	}
}

// ReviewCodeInput is the input schema for the dedicated read-only review_code MCP tool.
type ReviewCodeInput struct {
	Mode              string   `json:"mode,omitempty" jsonschema:"Review mode: \"diff\" (default; branch/working-tree changes), \"full\" (full-repo or subtree audit), \"security\" (exploitable security audit suppressing non-security style Nits), or \"arch\" (architecture and trade-off review)"`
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

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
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
		if tasksURL != "" {
			resp["tasks_url"] = tasksURL
		}
		if input.SerialModules {
			resp["serial_modules"] = true
		}
		if title != "" {
			resp["title"] = title
		}
		return jsonToolResult(resp)
	})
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

func startBackgroundReview(deps Dependencies, prepReview *subagent.PreparedReview, onRelease func(), title, model, provider string, timeout time.Duration) (*task.BGTaskInfo, error) {
	var prepCmd *subagent.PreparedCommand
	label := formatBackgroundReviewLabel(prepReview, title)

	return deps.Tasks.StartExternalBG(task.ExternalBGOptions{
		IDPrefix:             "rev",
		Project:              prepReview.Project,
		RepoRoot:             prepReview.RepoRoot,
		WorkDir:              prepReview.ReviewWorkDir,
		CommandLabel:         label,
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
func NewReviewHTTPHandler(deps Dependencies) (http.Handler, error) {
	if deps.Plan != nil {
		deps.Config = deps.Plan.Config()
	}
	if deps.Config == nil || deps.Subagent == nil || deps.Workspace == nil || deps.Tasks == nil {
		return nil, errors.New("config, subagent engine, workspace service, and task manager are required for review HTTP API")
	}
	tokenEnv := strings.TrimSpace(deps.Config.Sideload.Subagent.ReviewHTTP.BearerTokenEnv)
	expectedToken := strings.TrimSpace(os.Getenv(tokenEnv))
	if expectedToken == "" {
		return nil, fmt.Errorf("subagent.review_http.bearer_token_env %q is not set or empty", tokenEnv)
	}
	expectedHash := sha256.Sum256([]byte(expectedToken))

	ipResolver, err := security.NewClientIPResolver(deps.Config.Server.TrustedProxies, deps.Config.Server.ClientIPHeader)
	if err != nil {
		return nil, fmt.Errorf("review HTTP client IP resolver: %w", err)
	}
	maxConcurrent := deps.Config.Sideload.Subagent.ReviewHTTP.MaxConcurrent
	if maxConcurrent <= 0 {
		maxConcurrent = defaultReviewHTTPMaxConcurrent
	}
	rateLimit := deps.Config.Sideload.Subagent.ReviewHTTP.RateLimitPerMin
	if rateLimit <= 0 {
		rateLimit = defaultReviewHTTPRateLimitPerMin
	}
	sem := make(chan struct{}, maxConcurrent)
	limiter := newReviewHTTPRateLimiter(rateLimit, reviewHTTPRateWindow)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed; use POST")
			return
		}

		// Enforce per-IP rate limiting BEFORE Bearer token authentication so
		// unauthenticated brute-force probes are throttled immediately.
		clientIP := ipResolver.ClientIP(r)
		if !limiter.Allow(clientIP, time.Now()) {
			w.Header().Set("Retry-After", "60")
			writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded for review endpoint")
			return
		}

		// Constant-time Bearer authentication
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		const bearerPrefix = "Bearer "
		if len(authHeader) <= len(bearerPrefix) || !strings.EqualFold(authHeader[:len(bearerPrefix)], bearerPrefix) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="workspace-mcp-review"`)
			writeJSONError(w, http.StatusUnauthorized, "missing or invalid Authorization Bearer token")
			return
		}
		providedHash := sha256.Sum256([]byte(strings.TrimSpace(authHeader[len(bearerPrefix):])))
		if subtle.ConstantTimeCompare(providedHash[:], expectedHash[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="workspace-mcp-review"`)
			writeJSONError(w, http.StatusUnauthorized, "invalid Bearer token")
			return
		}

		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			if fn := reviewHTTPOnSlotAcquired; fn != nil {
				fn()
			}
		default:
			w.Header().Set("Retry-After", "10")
			writeJSONError(w, http.StatusServiceUnavailable, "maximum concurrent review requests reached; try again later")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxReviewHTTPBodyBytes)
		var req ReviewHTTPRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds maximum allowed size")
				return
			}
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON request body: %v", err))
			return
		}
		// Reject trailing garbage after the JSON object
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSONError(w, http.StatusBadRequest, "request body must contain a single JSON object")
			return
		}

		projectID, repoRoot, statusCode, err := resolveOrCloneReviewRepo(r.Context(), deps, req)
		if err != nil {
			publicMsg := "failed to resolve repository for review"
			if statusCode == http.StatusBadRequest {
				publicMsg = "invalid review request"
			}
			writeReviewError(w, deps, statusCode, publicMsg, err)
			return
		}

		shouldFetch := true
		if req.Fetch != nil {
			shouldFetch = *req.Fetch
		} else if strings.TrimSpace(req.BaseRef) == "" && strings.TrimSpace(req.HeadRef) == "" {
			shouldFetch = false
		}
		//Why: Hold the exclusive repo write lock during PrepareReview; downgrade to a
		// non-exclusive read slot across RunReview only when PrepareReview created an
		// isolated worktree, keeping the exclusive lock for live working-tree reviews.
		downgradeToRead, releaseAll, lockErr := deps.Tasks.BeginRepoWriteActivityWithHandoff(r.Context(), projectID)
		if lockErr != nil {
			writeReviewError(w, deps, http.StatusConflict, "repository is busy with a scoped dispatch or lifecycle operation", lockErr)
			return
		}
		defer releaseAll()

		var regWT func(string) func()
		if deps.Tasks != nil {
			regWT = deps.Tasks.RegisterActiveReviewWorktree
		}
		prepReview, err := deps.Subagent.PrepareReview(r.Context(), subagent.ReviewPrepareOptions{
			Mode:              req.Mode,
			Project:           projectID,
			RepoRoot:          repoRoot,
			BaseRef:           req.BaseRef,
			HeadRef:           req.HeadRef,
			Paths:             req.Paths,
			ExcludePaths:      req.ExcludePaths,
			ExcludeCategories: req.ExcludeCategories,
			MinSeverity:       req.MinSeverity,
			Focus:             req.Focus,
			Fetch:             shouldFetch,
			Git:               deps.Tasks,
			RegisterWorktree:  regWT,
		})
		if err != nil {
			writeReviewError(w, deps, http.StatusBadRequest, "failed to prepare review for the requested repository and refs", err)
			return
		}
		defer prepReview.Cleanup()
		//Why: Only downgrade when reviewing an isolated worktree; non-isolated live-tree
		// reviews must keep the exclusive repo write lock held until deferred releaseAll().
		if prepReview.Isolated {
			downgradeToRead()
		}

		timeout, err := parseOptionalTimeoutSec("timeout_sec", req.TimeoutSec)
		if err != nil {
			writeReviewError(w, deps, http.StatusBadRequest, "invalid timeout_sec", err)
			return
		}
		effDeadline := timeout
		if effDeadline <= 0 {
			effDeadline = deps.Config.Sideload.Subagent.DefaultTimeout.Duration
		}
		if maxT := deps.Config.Sideload.Subagent.MaxTimeout.Duration; maxT > 0 && effDeadline > maxT {
			effDeadline = maxT
		}
		if effDeadline > 0 {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(effDeadline + 15*time.Second))
		}
		res, err := deps.Subagent.RunReview(r.Context(), prepReview, req.Model, req.Provider, timeout)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				//Why: Surface pre-start/prepare context deadlines as 504 Gateway Timeout
				// consistently with res.TimedOut so CI callers never see a misleading 500.
				writeReviewError(w, deps, http.StatusGatewayTimeout, "review execution timed out", err)
				return
			}
			writeReviewError(w, deps, http.StatusInternalServerError, "review execution failed", err)
			return
		}
		if res == nil {
			writeReviewError(w, deps, http.StatusBadGateway, "review execution failed", errors.New("subagent returned empty review result"))
			return
		}
		if res.TimedOut {
			//Why: Engine.Run surfaces timeouts via TimedOut=true with err==nil; return 504 so
			// HTTP/CI callers never mistake a timed-out review for a clean pass.
			detail := strings.TrimSpace(res.ErrorMessage)
			if detail == "" {
				detail = "subagent review timed out"
			}
			writeReviewError(w, deps, http.StatusGatewayTimeout, "review execution timed out", errors.New(detail))
			return
		}
		if strings.EqualFold(strings.TrimSpace(res.StopReason), "error") || res.ExitCode != 0 {
			//Why: Subagent CLIs can exit 0 with StopReason "error" or exit non-zero with err==nil;
			// return 502 so HTTP/CI callers never mistake an aborted run for a clean pass.
			detail := strings.TrimSpace(res.ErrorMessage)
			if detail == "" {
				if res.ExitCode != 0 {
					detail = fmt.Sprintf("subagent exited with code %d", res.ExitCode)
				} else {
					detail = "subagent stopped with reason: error"
				}
			}
			writeReviewError(w, deps, http.StatusBadGateway, "review execution aborted", errors.New(detail))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(res)
	}), nil
}

func resolveOrCloneReviewRepo(ctx context.Context, deps Dependencies, req ReviewHTTPRequest) (string, string, int, error) {
	project := strings.TrimSpace(req.Project)
	repoURL := strings.TrimSpace(req.RepoURL)
	if project == "" && repoURL == "" {
		return "", "", http.StatusBadRequest, errors.New("either project or repo_url is required")
	}

	if project != "" {
		projectID, repoRoot, err := deps.Workspace.ResolveRepoRoot(project)
		if err == nil {
			if repoURL != "" {
				urlProj, urlErr := task.ResolveCloneProjectID(cloneOptionsFromConfig(deps.Config, task.CloneRepoOptions{
					URL: repoURL,
				}))
				if urlErr != nil {
					return "", "", http.StatusBadRequest, urlErr
				}
				if urlProj != projectID {
					return "", "", http.StatusBadRequest, fmt.Errorf("project %q does not match repo_url target %q", projectID, urlProj)
				}
			}
			if _, statErr := os.Stat(repoRoot); statErr == nil {
				return projectID, repoRoot, http.StatusOK, nil
			}
			// Not cloned yet: if repo_url is supplied (or canonical host/owner/repo can be cloned), clone below.
			if repoURL == "" {
				parts := strings.Split(projectID, "/")
				if len(parts) == 3 {
					repoURL = "https://" + projectID + ".git"
				}
			}
		} else {
			return "", "", http.StatusForbidden, err
		}
	}

	cloneOpts := cloneOptionsFromConfig(deps.Config, task.CloneRepoOptions{
		URL: repoURL,
	})
	targetProj, err := task.ResolveCloneProjectID(cloneOpts)
	if err != nil {
		return "", "", http.StatusBadRequest, err
	}
	if !deps.Workspace.IsProjectAllowed(targetProj) {
		return "", "", http.StatusForbidden, fmt.Errorf("project %q is not in allowed_projects", targetProj)
	}

	// If already cloned locally, reuse it directly.
	if existingID, existingRoot, resErr := deps.Workspace.ResolveRepoRoot(targetProj); resErr == nil {
		if _, statErr := os.Stat(existingRoot); statErr == nil {
			return existingID, existingRoot, http.StatusOK, nil
		}
	}

	cloneRes, err := deps.Tasks.CloneRepoWithOptions(ctx, cloneOpts)
	if err != nil {
		return "", "", http.StatusBadGateway, fmt.Errorf("clone repository %q for review: %w", targetProj, err)
	}
	if cloneRes.ExitCode != 0 || cloneRes.TimedOut {
		return "", "", http.StatusBadGateway, fmt.Errorf("clone repository %q failed (exit=%d): %s", targetProj, cloneRes.ExitCode, cloneRes.Output)
	}
	return cloneRes.Project, cloneRes.WorkDir, http.StatusOK, nil
}

func writeReviewError(w http.ResponseWriter, deps Dependencies, status int, publicMsg string, err error) {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	// Keep absolute paths, git stderr, and other internal details in server logs only.
	logger.Error("review HTTP request failed", "status", status, "error", err)
	writeJSONError(w, status, publicMsg)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

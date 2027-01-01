package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

const (
	maxTransientShardRetries       = 1
	maxConsecutiveUpstreamFailures = 2
)

// Overridable in unit tests so retry backoff and budget gates run deterministically without sleeping.
var (
	serialShardRetryBackoff   = 5 * time.Second
	serialShardMinRetryBudget = 30 * time.Second
	serialShardRunReview      = func(ctx context.Context, eng *subagent.Engine, prep *subagent.PreparedReview, model, provider string, timeout time.Duration) (*subagent.ReviewResult, error) {
		return eng.RunReview(ctx, prep, model, provider, timeout)
	}
)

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
			collectTimeout := 60 * time.Second
			if timeout > 0 && timeout < collectTimeout {
				collectTimeout = timeout
			}
			collectCtx, cancelCollect := context.WithTimeout(taskCtx, collectTimeout)
			files, listErr := deps.Subagent.CollectReviewTargetFiles(collectCtx, base, prepOpts)
			cancelCollect()
			if listErr != nil {
				_, _ = fmt.Fprintf(out, "Sharded review failed during target file discovery: %v\n", listErr)
				return 1, listErr
			}
			shards := subagent.PlanReviewShards(files)
			if len(shards) <= 1 {
				return runSingleShardFallback(taskCtx, out, deps, base, model, provider, timeout, runStart, &capturedSummary)
			}
			return runSerialReviewShards(taskCtx, out, deps, base, prepOpts, shards, model, provider, timeout, runStart, &capturedSummary)
		},
		OnComplete: func(_ task.BGStatus) {
			base.Cleanup()
			if onRelease != nil {
				onRelease()
			}
		},
	})
}

// recordSingleShardFailure ensures every single-shard failure path writes a bounded
// diagnostic to both the task output stream and capturedSummary even when FinalText
// was already emitted (since watchInProcessBGTask does not persist runErr separately).
func recordSingleShardFailure(out io.Writer, capturedSummary *atomic.Value, priorBody, diag string) {
	diag = strings.TrimSpace(diag)
	if diag == "" {
		diag = "review failed"
	}
	line := fmt.Sprintf("[review failed] %s", diag)
	_, _ = io.WriteString(out, line+"\n")
	maxBytes := subagent.DefaultMaxShardedReportBytes
	var combined string
	if priorBody == "" || len(line)+2 >= maxBytes {
		combined = subagent.BoundShardFinalText(line, maxBytes)
	} else {
		// Place the failure diagnostic first so downstream prefix-preserving summary
		// truncation (e.g. 4 KiB completion notifications or output_mode="summary")
		// always retains the failure reason even when priorBody is large.
		trimmedPrior := subagent.BoundShardFinalText(priorBody, maxBytes-len(line)-2)
		combined = line + "\n\n" + trimmedPrior
	}
	capturedSummary.Store(combined)
}

func runSingleShardFallback(
	taskCtx context.Context,
	out io.Writer,
	deps Dependencies,
	base *subagent.PreparedReview,
	model, provider string,
	timeout time.Duration,
	runStart time.Time,
	capturedSummary *atomic.Value,
) (int, error) {
	//Why: Account for target discovery elapsed time so single-shard fallback stays
	// strictly bounded by the same timeout_sec budget as sharded execution.
	effectiveTimeout := timeout
	if timeout > 0 {
		effectiveTimeout = timeout - time.Since(runStart)
		if effectiveTimeout <= 0 {
			recordSingleShardFailure(out, capturedSummary, "", context.DeadlineExceeded.Error())
			return 1, context.DeadlineExceeded
		}
	}
	res, runErr := deps.Subagent.RunReview(taskCtx, base, model, provider, effectiveTimeout)
	if runErr != nil {
		recordSingleShardFailure(out, capturedSummary, "", runErr.Error())
		return 1, runErr
	}
	body := strings.TrimSpace(res.FinalText)
	if body == "" && strings.TrimSpace(res.ErrorMessage) != "" {
		body = strings.TrimSpace(res.ErrorMessage)
	}
	var bounded string
	if body != "" {
		//Why: Bound retained single-shard fallback summary to DefaultMaxShardedReportBytes
		// so retained BG task summaries stay within the same memory ceiling as multi-shard runs.
		bounded = subagent.BoundShardFinalText(body, subagent.DefaultMaxShardedReportBytes)
		capturedSummary.Store(bounded)
		if _, err := io.WriteString(out, bounded+"\n"); err != nil {
			return 1, err
		}
	}
	if res.TimedOut {
		recordSingleShardFailure(out, capturedSummary, bounded, context.DeadlineExceeded.Error())
		return 1, context.DeadlineExceeded
	}
	if res.ExitCode != 0 || strings.TrimSpace(res.ErrorMessage) != "" || subagent.IsAbnormalReviewStopReason(res.StopReason) {
		code := res.ExitCode
		if code == 0 {
			code = 1
		}
		msg := strings.TrimSpace(res.ErrorMessage)
		if msg == "" {
			if subagent.IsAbnormalReviewStopReason(res.StopReason) {
				msg = fmt.Sprintf("review exited %d with abnormal stop_reason=%q", res.ExitCode, strings.TrimSpace(res.StopReason))
			} else {
				msg = "review failed"
			}
		}
		recordSingleShardFailure(out, capturedSummary, bounded, msg)
		return code, errors.New(msg)
	}
	//Why: Match multi-shard verdict semantics so a single-shard fallback
	// returning INCOMPLETE or an unparseable/empty verdict does not silently
	// report BGStatusCompleted.
	switch verdict := subagent.ParseReviewVerdict(res.FinalText); verdict {
	case "APPROVE", "COMMENT", "REQUEST_CHANGES":
	default:
		msg := fmt.Sprintf("review returned incomplete verdict %q", verdict)
		recordSingleShardFailure(out, capturedSummary, bounded, msg)
		return 1, errors.New(msg)
	}
	return 0, nil
}

func runSerialReviewShards(
	taskCtx context.Context,
	out io.Writer,
	deps Dependencies,
	base *subagent.PreparedReview,
	prepOpts subagent.ReviewPrepareOptions,
	shards []subagent.ReviewShard,
	model, provider string,
	timeout time.Duration,
	runStart time.Time,
	capturedSummary *atomic.Value,
) (int, error) {
	serialCtx := taskCtx
	var cancelSerial context.CancelFunc
	if totalBudget := serialShardedTotalTimeout(timeout, len(shards)); totalBudget > 0 {
		//Why: Account for target discovery elapsed time so total discovery + shard
		// execution stays bounded by timeout_sec * shard_count.
		remaining := totalBudget - time.Since(runStart)
		if remaining <= 0 {
			msg := fmt.Sprintf("sharded review timed out during discovery: %v", context.DeadlineExceeded)
			recordSingleShardFailure(out, capturedSummary, "", msg)
			return 1, context.DeadlineExceeded
		}
		serialCtx, cancelSerial = context.WithTimeout(taskCtx, remaining)
		defer cancelSerial()
	}
	outcomes := make([]subagent.ReviewShardOutcome, 0, len(shards))
	remainingTextBudget := subagent.DefaultMaxShardedReportBytes
	consecutiveUpstreamFailures := 0
	for i, shard := range shards {
		if err := serialCtx.Err(); err != nil {
			outcomes = append(outcomes, makeTerminatedShardOutcome(shard, "cancelled", err.Error(), &remainingTextBudget))
			continue
		}
		if consecutiveUpstreamFailures >= maxConsecutiveUpstreamFailures {
			remShards := len(shards) - i
			_, _ = fmt.Fprintf(out, "[serial_modules] aborting remaining %d shard(s) after %d consecutive upstream failures\n", remShards, consecutiveUpstreamFailures)
			skipMsg := fmt.Sprintf("skipped: aborted after %d consecutive upstream failures", consecutiveUpstreamFailures)
			for _, rem := range shards[i:] {
				outcomes = append(outcomes, makeTerminatedShardOutcome(rem, "skipped", skipMsg, &remainingTextBudget))
			}
			break
		}
		outcome, isTransient := executeSerialReviewShard(serialCtx, out, deps, base, prepOpts, shard, model, provider, timeout, &remainingTextBudget)
		if isTransient {
			consecutiveUpstreamFailures++
		} else {
			consecutiveUpstreamFailures = 0
		}
		safeMod := subagent.SanitizeModuleDisplay(shard.Module)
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
}

func executeSerialReviewShard(
	serialCtx context.Context,
	out io.Writer,
	deps Dependencies,
	base *subagent.PreparedReview,
	prepOpts subagent.ReviewPrepareOptions,
	shard subagent.ReviewShard,
	model, provider string,
	timeout time.Duration,
	remainingTextBudget *int,
) (subagent.ReviewShardOutcome, bool) {
	safeMod := subagent.SanitizeModuleDisplay(shard.Module)
	shardStart := time.Now()
	//Why: Bound shard preparation, all attempts, and backoff strictly within the
	// per-shard timeout budget (and outer serialCtx deadline) so diff-mode prep or
	// retries can never overrun timeout_sec or steal budget from downstream shards.
	var shardDeadline time.Time
	if timeout > 0 {
		shardDeadline = shardStart.Add(timeout)
	}
	if ctxDeadline, ok := serialCtx.Deadline(); ok && (shardDeadline.IsZero() || ctxDeadline.Before(shardDeadline)) {
		shardDeadline = ctxDeadline
	}
	prepCtx := serialCtx
	var cancelPrep context.CancelFunc
	if !shardDeadline.IsZero() {
		prepCtx, cancelPrep = context.WithDeadline(serialCtx, shardDeadline)
	}
	shardPrep := deps.Subagent.PrepareShardReview(prepCtx, base, shard, prepOpts)
	if cancelPrep != nil {
		cancelPrep()
	}
	prepMs := time.Since(shardStart).Milliseconds()
	if !shardDeadline.IsZero() && time.Until(shardDeadline) <= 0 {
		outcome := subagent.ReviewShardOutcome{
			Shard:        shard,
			Status:       "timed_out",
			Verdict:      "INCOMPLETE",
			TimedOut:     true,
			ErrorMessage: context.DeadlineExceeded.Error(),
			DurationMs:   prepMs,
		}
		commitShardOutcomeBudget(&outcome, remainingTextBudget)
		return outcome, false
	}
	var (
		outcome         subagent.ReviewShardOutcome
		isTransient     bool
		totalReportedMs = prepMs
	)
	for attempt := 0; attempt <= maxTransientShardRetries; attempt++ {
		if attempt == 0 {
			_, _ = fmt.Fprintf(out, "[serial_modules] shard %d/%d starting: %s (%d files)\n", shard.Index, shard.Total, safeMod, len(shard.Files))
		}
		attemptTimeout := timeout
		if !shardDeadline.IsZero() {
			rem := time.Until(shardDeadline)
			if rem <= 0 {
				rem = time.Nanosecond
			}
			if attemptTimeout <= 0 || rem < attemptTimeout {
				attemptTimeout = rem
			}
		}
		attemptStart := time.Now()
		res, runErr := serialShardRunReview(serialCtx, deps.Subagent, shardPrep, model, provider, attemptTimeout)
		var transientCat string
		outcome, transientCat, isTransient = buildShardOutcome(shard, res, runErr, time.Since(attemptStart).Milliseconds())
		totalReportedMs += outcome.DurationMs
		if !isTransient || attempt >= maxTransientShardRetries {
			break
		}
		if !hasRetryBudget(serialCtx, shardDeadline) {
			_, _ = fmt.Fprintf(out, "[serial_modules] shard %d/%d transient upstream error (%s); skipping retry due to remaining timeout budget\n", shard.Index, shard.Total, transientCat)
			break
		}
		_, _ = fmt.Fprintf(out, "[serial_modules] shard %d/%d transient upstream error (%s); retrying (%d/%d) after %s\n", shard.Index, shard.Total, transientCat, attempt+1, maxTransientShardRetries, serialShardRetryBackoff)
		backoffStart := time.Now()
		if !waitRetryBackoff(serialCtx, serialShardRetryBackoff) {
			totalReportedMs += time.Since(backoffStart).Milliseconds()
			break
		}
		totalReportedMs += time.Since(backoffStart).Milliseconds()
	}
	if wallMs := time.Since(shardStart).Milliseconds(); wallMs > totalReportedMs {
		outcome.DurationMs = wallMs
	} else {
		outcome.DurationMs = totalReportedMs
	}
	commitShardOutcomeBudget(&outcome, remainingTextBudget)
	return outcome, isTransient
}

func hasRetryBudget(ctx context.Context, shardDeadline time.Time) bool {
	minNeeded := serialShardRetryBackoff + serialShardMinRetryBudget
	if !shardDeadline.IsZero() && time.Until(shardDeadline) < minNeeded {
		return false
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && time.Until(ctxDeadline) < minNeeded {
		return false
	}
	return ctx.Err() == nil
}

func waitRetryBackoff(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func makeTerminatedShardOutcome(shard subagent.ReviewShard, status, msg string, remainingTextBudget *int) subagent.ReviewShardOutcome {
	outcome := subagent.ReviewShardOutcome{
		Shard:        shard,
		Status:       status,
		Verdict:      "UNKNOWN",
		ExitCode:     -1,
		ErrorMessage: msg,
	}
	commitShardOutcomeBudget(&outcome, remainingTextBudget)
	return outcome
}

func buildShardOutcome(shard subagent.ReviewShard, res *subagent.ReviewResult, runErr error, elapsedMs int64) (subagent.ReviewShardOutcome, string, bool) {
	outcome := subagent.ReviewShardOutcome{Shard: shard, Verdict: "UNKNOWN", DurationMs: elapsedMs}
	if runErr != nil {
		outcome.ExitCode = -1
		outcome.ErrorMessage = runErr.Error()
		if errors.Is(runErr, context.DeadlineExceeded) {
			//Why: Engine.Run can surface a pre-start or PrepareCommand deadline
			// via runErr instead of res.TimedOut; classify it as timed_out so
			// the shard table and terminal BG status accurately report timeout.
			outcome.TimedOut = true
			outcome.Status = "timed_out"
			return outcome, "", false
		}
		outcome.Status = "failed"
		cat, ok := subagent.ClassifyTransientReviewError(runErr, outcome.ErrorMessage, "")
		return outcome, cat, ok
	}
	outcome.ExitCode = res.ExitCode
	if res.DurationMs > 0 {
		outcome.DurationMs = res.DurationMs
	}
	outcome.TimedOut = res.TimedOut
	outcome.ErrorMessage = strings.TrimSpace(res.ErrorMessage)
	outcome.StopReason = res.StopReason
	//Why: Parse the verdict from full shard text before bounding retained FinalText.
	outcome.Verdict = subagent.ParseReviewVerdict(res.FinalText)
	outcome.FinalText = res.FinalText
	switch {
	case res.TimedOut:
		outcome.Status = "timed_out"
	case res.ExitCode != 0 || outcome.ErrorMessage != "" || subagent.IsAbnormalReviewStopReason(res.StopReason) || outcome.Verdict == "UNKNOWN":
		outcome.Status = "failed"
		if outcome.ErrorMessage == "" {
			outcome.ErrorMessage = synthesizeShardFailureDiagnostic(res, outcome.Verdict)
		}
	default:
		outcome.Status = "completed"
	}
	if outcome.Status != "failed" {
		return outcome, "", false
	}
	cat, ok := subagent.ClassifyTransientReviewError(nil, res.ErrorMessage, res.StopReason)
	return outcome, cat, ok
}

func synthesizeShardFailureDiagnostic(res *subagent.ReviewResult, verdict string) string {
	if subagent.IsAbnormalReviewStopReason(res.StopReason) {
		return fmt.Sprintf("subagent exited %d with abnormal stop_reason=%q and verdict=%s", res.ExitCode, strings.TrimSpace(res.StopReason), verdict)
	}
	if res.ExitCode != 0 {
		return fmt.Sprintf("subagent exited with code %d", res.ExitCode)
	}
	if strings.TrimSpace(res.FinalText) == "" {
		return "subagent exited 0 with empty output and no verdict"
	}
	return "subagent exited 0 without emitting a recognized review verdict"
}

func commitShardOutcomeBudget(outcome *subagent.ReviewShardOutcome, remainingTextBudget *int) {
	if outcome.ErrorMessage != "" {
		errBudget := subagent.DefaultMaxShardErrorMessageBytes
		if *remainingTextBudget < errBudget {
			errBudget = *remainingTextBudget
		}
		if errBudget > 0 {
			outcome.ErrorMessage = subagent.BoundShardErrorMessage(outcome.ErrorMessage, errBudget)
			*remainingTextBudget -= len(outcome.ErrorMessage)
			if *remainingTextBudget < 0 {
				*remainingTextBudget = 0
			}
		} else {
			outcome.ErrorMessage = ""
		}
	}
	if strings.TrimSpace(outcome.FinalText) != "" {
		if *remainingTextBudget > 0 {
			shardBudget := subagent.DefaultMaxShardFinalTextBytes
			if *remainingTextBudget < shardBudget {
				shardBudget = *remainingTextBudget
			}
			outcome.FinalText = subagent.BoundShardFinalText(outcome.FinalText, shardBudget)
			*remainingTextBudget -= len(outcome.FinalText)
			if *remainingTextBudget < 0 {
				*remainingTextBudget = 0
			}
		} else {
			outcome.FinalText = "... [shard output omitted to stay within aggregated report budget]"
		}
	}
}

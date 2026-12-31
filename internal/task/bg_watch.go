package task

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// StartBG starts a long-running command inside a <host>/<owner>/<repo> directory in its own
// process group and returns its initial task metadata. Direct invocations of gh or tea are
// rejected so forge CLIs always run on the control plane via RunControlCLI.
func (m *Manager) StartBG(project, workDir, command string, timeout time.Duration) (*BGTaskInfo, error) {
	return m.StartBGWithOptions(project, workDir, command, timeout, StartBGOptions{})
}

// StartBGWithOptions starts a long-running command inside a <host>/<owner>/<repo> directory
// with optional per-task settings such as explicit completion notification overrides.
func (m *Manager) StartBGWithOptions(project, workDir, command string, timeout time.Duration, opts StartBGOptions) (*BGTaskInfo, error) {
	if strings.TrimSpace(command) == "" {
		return nil, errors.New("command cannot be empty")
	}
	if forbidden, ok := detectForbiddenShellCLI(command); ok {
		return nil, formatForbiddenShellCLIError("start_bg", forbidden)
	}
	resolvedDir, err := m.guard.ResolveDir(workDir)
	if err != nil {
		return nil, err
	}
	project, err = m.resolveCanonicalProject(project, workDir, resolvedDir)
	if err != nil {
		return nil, err
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))

	return m.launchBGTask(bgLaunchSpec{
		IDPrefix:       "bg",
		Kind:           BGTaskKindShell,
		Project:        project,
		RepoRoot:       repoRoot,
		WorkDir:        resolvedDir,
		CommandLabel:   command,
		Timeout:        timeout,
		NotifyOverride: opts.Notify,
		ExtraCheckLocked: func() error {
			if m.activeLifecycle[repoRoot] > 0 {
				return fmt.Errorf("cannot start background task for %q while a Dev Container lifecycle operation is in progress", project)
			}
			if m.activeScopedDispatch[repoRoot] > 0 {
				return fmt.Errorf("cannot start background task for %q while a role-scoped subagent dispatch is active", project)
			}
			if err := m.activeRepoWriteErrorLocked(repoRoot, project); err != nil {
				return err
			}
			return nil
		},
		Prepare: func(taskCtx context.Context, id, execID string) (*bgPreparedCmd, error) {
			executor, err := m.router.ResolveChecked(project, repoRoot)
			if err != nil {
				return nil, err
			}
			filteredEnv := m.output.FilterEnv(os.Environ())
			var cmd *exec.Cmd
			var tempDir string
			if executor.Mode() == runtime.ModeDirect {
				var tmpErr error
				tempDir, tmpErr = os.MkdirTemp("", "ws-direct-tmp-*")
				if tmpErr != nil {
					return nil, fmt.Errorf("create ephemeral sandbox temp dir: %w", tmpErr)
				}
				cmd, err = security.PrepareLandlockCommand(taskCtx, security.LandlockCommandRequest{
					Config:   m.limits.Sandbox,
					RepoRoot: repoRoot,
					WorkDir:  resolvedDir,
					TempDir:  tempDir,
					Command:  "bash",
					Args:     []string{"-c", command},
					Env:      filteredEnv,
				})
			} else {
				cmd, err = m.prepareDevContainerCommand(taskCtx, executor, repoRoot, 0, 0, id, runtime.CommandSpec{
					ProjectName: project,
					RepoRoot:    repoRoot,
					WorkDir:     resolvedDir,
					ExecID:      execID,
					Command:     "bash",
					Args:        []string{"-c", command},
					Env:         filteredEnv,
				})
			}
			if err != nil {
				if tempDir != "" {
					_ = os.RemoveAll(tempDir)
				}
				if errors.Is(err, exec.ErrNotFound) {
					m.NotifyMissingTool("start_bg", resolvedDir, missingToolName(err, "bash"), err)
				}
				return nil, err
			}
			var redactFn func([]byte) []byte
			redactMaxLen := 0
			if m.output != nil {
				if redactMaxLen = m.output.MaxRedactValueLen(); redactMaxLen > 0 {
					redactFn = m.output.RedactSecrets
				}
			}
			return &bgPreparedCmd{
				Cmd:          cmd,
				RuntimeMode:  executor.Mode(),
				TempDir:      tempDir,
				Redact:       redactFn,
				RedactMaxLen: redactMaxLen,
				OnStartError: func(startedCmd *exec.Cmd, startErr error) error {
					if errors.Is(startErr, exec.ErrNotFound) {
						missing := missingToolName(startErr, startedCmd.Path)
						missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, startErr)
						m.NotifyMissingTool("start_bg", resolvedDir, missing, missingErr)
						return missingErr
					}
					return fmt.Errorf("start background command: %w", startErr)
				},
			}, nil
		},
		OnStarted: func(info BGTaskInfo) {
			slog.Debug("started background task",
				"task_id", info.ID,
				"project", project,
				"runtime_mode", info.RuntimeMode,
				"repo_root", repoRoot,
				"work_dir", resolvedDir,
			)
		},
	})
}

// signalKill terminates bt's process group strictly while the leader is un-reaped;
// otherwise it falls back to cmd.Process.Kill() when WaitBeforeReap did not observe
// exit on platforms with race-free post-reap os.Process.Kill() (Windows HANDLE /
// Linux pidfd).
func (bt *bgTask) signalKill() {
	if bt == nil || bt.cmd == nil {
		return
	}
	bt.mu.Lock()
	signaled := false
	leaderExited := bt.leaderExited
	//Why: Use the per-process handle safety captured right after Start() (before Wait()
	// can release the handle) so partial pidfd syscall blocks never degrade to raw PID
	// signaling concurrently with cmd.Wait().
	safeFallback := bt.safePostReapKill
	//Why: Linux pidfd_open does not reserve numeric PID/PGID after cmd.Wait() reaps
	// the leader, so raw -pid signaling must strictly gate on !bt.reaped.
	if !bt.reaped {
		procutil.KillProcessGroupOrProcessGuarded(bt.cmd, syscall.SIGKILL, safeFallback)
		signaled = true
	}
	bt.mu.Unlock()
	if !signaled && !leaderExited && safeFallback && bt.cmd.Process != nil {
		_ = bt.cmd.Process.Kill()
	}
	if bt.info.RuntimeMode == runtime.ModeDirect && bt.execID != "" {
		//Why: Terminate direct-mode descendants that detached via setsid/setpgid
		// and therefore escaped process-group (-pid) signaling.
		procutil.KillTaggedProcesses(taskRunIDEnv, bt.execID, syscall.SIGKILL)
	}
}

func (m *Manager) watchBGTask(taskCtx context.Context, bt *bgTask) {
	if bt.trackedInBGWG {
		defer m.bgWG.Done()
	}
	defer bt.cancel()
	closeResources := func() {
		if bt.logFile != nil {
			_ = bt.logFile.Close()
			bt.logFile = nil
		}
		if bt.tempDir != "" {
			_ = os.RemoveAll(bt.tempDir)
			bt.tempDir = ""
		}
	}
	defer closeResources()

	//Why: Attach a Linux pidfd handle on bt under bt.mu for lifecycle tracking only;
	// raw -pid signaling in signalKill is gated strictly on !bt.reaped because pidfd
	// does not prevent numeric PID/PGID recycling after cmd.Wait() reaps the child.
	// Evaluate ProcessKillSafeAfterReap BEFORE PinProcessGroup opens our own pidfd.
	hasHandle := procutil.ProcessKillSafeAfterReap(bt.cmd)
	pgPin := pinProcessGroupFn(bt.cmd)
	safePostReapKill := hasHandle && (goruntime.GOOS != "linux" || pgPin.Pinned())
	bt.mu.Lock()
	bt.pgPin = pgPin
	bt.safePostReapKill = safePostReapKill
	bt.mu.Unlock()
	defer func() {
		bt.mu.Lock()
		pin := bt.pgPin
		bt.pgPin = nil
		bt.mu.Unlock()
		pin.Close()
	}()

	waitDone := startBGProcessWaiter(bt, safePostReapKill)
	waitErr, timedOut := m.quiesceBGProcess(taskCtx, bt, waitDone)

	now := time.Now()
	exitCode := procutil.ExtractExitCode(bt.cmd, waitErr)

	bt.mu.Lock()
	wasKilled := bt.killRequested
	logPath := bt.info.LogPath
	bt.mu.Unlock()

	finalStatus := classifyBGTerminalStatus(waitErr, exitCode, wasKilled, timedOut)
	outputTail, trustedSessionID, renderedSummary := finalizeBGTaskSummary(bt, logPath)
	//Why: Subagent CLIs (e.g. pi) can exit 0 after exhausting retries on a network
	// error (UND_ERR_SOCKET/ECONNRESET) and emit `Stop Reason: error` in the summary
	// header. Downgrade BGStatusCompleted to BGStatusFailed so callers, email alerts,
	// and checkpoint gates never mistake an aborted subagent run for a clean pass.
	if finalStatus == BGStatusCompleted && (summaryHasErrorStopReason(renderedSummary) || summaryHasWritePolicyFailure(renderedSummary)) {
		finalStatus = BGStatusFailed
	}

	// Run completion hooks (e.g. clone cleanup, review lock release, write-policy
	// rollback) BEFORE publishing terminal status and closing doneCh so callers
	// observing terminal status via WaitBG/KillBG/ListBG never race with cleanup.
	if bt.onComplete != nil {
		bt.onComplete(finalStatus)
	}
	//Why: Release Stdout/Stderr writer chains (redactingWriter -> StreamLogCompactor)
	// and flush closures once cmd.Wait and final flush have finished so retained
	// completed tasks do not pin multi-MiB compactor buffers in memory.
	if bt.cmd != nil {
		bt.cmd.Stdout = nil
		bt.cmd.Stderr = nil
	}
	bt.flushFn = nil
	closeResources()
	if logErr := bt.buf.LogWriteErr(); logErr != nil {
		slog.Warn("background task log persistence failed",
			"task_id", bt.info.ID,
			"log_path", logPath,
			"error", logErr,
		)
	}

	bt.mu.Lock()
	bt.info.ExitCode = exitCode
	bt.info.FinishedAt = &now
	bt.info.Status = finalStatus
	if trustedSessionID != "" {
		bt.info.SessionID = trustedSessionID
	}
	if renderedSummary != "" {
		bt.renderedSummary = renderedSummary
	}
	snap := bt.info
	bt.mu.Unlock()

	// Prune finished tasks before closing doneCh so callers waking from WaitBG
	// always observe the retention limit deterministically.
	m.mu.Lock()
	m.pruneFinishedLocked()
	m.mu.Unlock()

	duration := now.Sub(snap.StartedAt)
	//Why: Evaluate policy and enqueue dispatchNotification (which increments m.notifyWG)
	// BEFORE closing bt.doneCh so WaitBG/Drain callers observing task completion never
	// race m.notifyWG.Wait() against a concurrent m.notifyWG.Add(1).
	m.notifyBGTaskCompletion(snap, bt, now, duration, outputTail)

	close(bt.doneCh)
	if m.router != nil {
		m.router.TouchDevContainerIfTracked(bt.repoRoot)
	}

	slog.Debug("background task finished",
		"task_id", snap.ID,
		"project", snap.Project,
		"runtime_mode", snap.RuntimeMode,
		"repo_root", bt.repoRoot,
		"work_dir", snap.WorkDir,
		"status", snap.Status,
		"exit_code", snap.ExitCode,
		"timed_out", timedOut,
		"duration_ms", duration.Milliseconds(),
	)
}

func startBGProcessWaiter(bt *bgTask, safePostReapKill bool) <-chan error {
	var onReapedOnce sync.Once
	fireOnReaped := func() {
		bt.mu.Lock()
		bt.reaped = true
		onReaped := bt.onReaped
		bt.mu.Unlock()
		//Why: Invoke onReaped strictly after cmd.Wait() returns so callers relying
		// on the documented post-Wait contract never observe premature reaping.
		if onReaped != nil {
			onReapedOnce.Do(onReaped)
		}
	}
	waitDone := make(chan error, 1)
	go func() {
		//Why: Always run WaitBeforeReap before cmd.Wait() (even when pidfd_open
		// succeeded), because Linux pidfd does not reserve numeric PID/PGID after reap.
		// Quiescing lingering same-PGID descendants while the leader is still an
		// un-reaped zombie guarantees zero PID-reuse races and prevents descendants
		// from leaking or stalling WaitDelay after bt.reaped blocks raw -pid kills.
		if waitBeforeReapFn(bt.cmd) {
			bt.mu.Lock()
			_ = procutil.KillProcessGroup(bt.cmd, syscall.SIGKILL)
			bt.leaderExited = true
			bt.reaped = true
			beforeReap := bt.beforeReap
			bt.mu.Unlock()
			if bt.customCancel != nil {
				bt.customCancel()
			}
			if beforeReap != nil {
				beforeReap()
			}
		} else if safePostReapKill {
			//Why: WaitBeforeReap is unavailable, but this OS guarantees race-free
			// os.Process.Kill() concurrently with cmd.Wait() (Windows HANDLE / Linux
			// pidfd). Mark bt.reaped before cmd.Wait() so KillBG/ctx.Done falls back
			// to cmd.Process.Kill() instead of racing raw kill(-pid) with reap, and
			// notify beforeReap so external guards (e.g. PreparedCommand) also suppress
			// raw kill(-pid) in customCancel() before cmd.Wait() begins.
			bt.mu.Lock()
			bt.reaped = true
			beforeReap := bt.beforeReap
			bt.mu.Unlock()
			if beforeReap != nil {
				beforeReap()
			}
		}
		//Why: When WaitBeforeReap fails on platforms without race-free post-reap
		// os.Process.Kill() (e.g. Darwin/BSD under kqueue FD exhaustion or Solaris/AIX),
		// leave bt.reaped unmarked until cmd.Wait() returns so cancellation/KillBG can
		// still terminate a live process instead of hanging indefinitely on <-waitDone.
		err := bt.cmd.Wait()
		fireOnReaped()
		waitDone <- err
	}()
	return waitDone
}

func (m *Manager) quiesceBGProcess(taskCtx context.Context, bt *bgTask, waitDone <-chan error) (waitErr error, timedOut bool) {
	cleanedUp := false
	select {
	case waitErr = <-waitDone:
	case <-taskCtx.Done():
		timedOut = errors.Is(taskCtx.Err(), context.DeadlineExceeded)
		//Why: Background tasks use ConfigureManagedProcessGroup (cmd.Cancel = nil) so
		// watchBGTask owns full process-group teardown (-pid) under bt.mu strictly
		// before reap (guarded by !bt.reaped).
		bt.signalKill()
		if bt.customCancel != nil {
			bt.customCancel()
		}
		if bt.info.RuntimeMode == runtime.ModeDevContainer {
			m.cleanupDevContainerExec(bt.repoRoot, bt.execID)
			cleanedUp = true
		}
		waitErr = <-waitDone
	}

	bt.mu.Lock()
	killRequested := bt.killRequested
	bt.mu.Unlock()
	if taskCtx.Err() != nil || killRequested {
		if !timedOut {
			timedOut = errors.Is(taskCtx.Err(), context.DeadlineExceeded)
		}
		if bt.customCancel != nil {
			bt.customCancel()
		}
		if !cleanedUp && bt.info.RuntimeMode == runtime.ModeDevContainer {
			m.cleanupDevContainerExec(bt.repoRoot, bt.execID)
			cleanedUp = true
		}
	}
	// Always quiesce external background processes (e.g. Docker subagent containers
	// or detached/env-scrubbed child groups) before formatSummary / EnforceWritePolicy executes.
	if bt.customCancel != nil {
		bt.customCancel()
	}
	if !cleanedUp && bt.info.RuntimeMode == runtime.ModeDevContainer {
		m.cleanupDevContainerExec(bt.repoRoot, bt.execID)
	}
	if bt.info.RuntimeMode == runtime.ModeDirect && bt.execID != "" {
		//Why: Quiesce any setsid/setpgid-detached descendants spawned by direct-mode
		// background tasks on cancel, timeout, or normal exit.
		procutil.KillTaggedProcesses(taskRunIDEnv, bt.execID, syscall.SIGKILL)
	}
	return waitErr, timedOut
}

func classifyBGTerminalStatus(waitErr error, exitCode int, wasKilled, timedOut bool) BGStatus {
	switch {
	case waitErr == nil || (errors.Is(waitErr, exec.ErrWaitDelay) && exitCode == 0):
		return BGStatusCompleted
	case wasKilled:
		return BGStatusKilled
	case timedOut:
		return BGStatusTimedOut
	default:
		return BGStatusFailed
	}
}

func finalizeBGTaskSummary(bt *bgTask, logPath string) (outputTail, trustedSessionID, renderedSummary string) {
	if bt.flushFn != nil {
		bt.flushFn()
		bt.flushFn = nil
	}
	bt.buf.Flush()

	outputTail = string(bt.buf.Tail(notifyTailBytes))
	if bt.formatSummary == nil {
		return outputTail, "", ""
	}

	rawOut := bt.buf.Bytes()
	if bt.buf.Truncated() && logPath != "" {
		if head := readLogHeader(logPath, 4096); len(head) > 0 {
			combined := make([]byte, 0, len(head)+96+len(rawOut))
			combined = append(combined, head...)
			//Why: Subprocess tasks (*exec.Cmd) prepend the first 4 KiB to recover
			// JSONL session headers; in-process tasks emit markdown/text, so splicing
			// head+tail without an explicit marker would silently corrupt the report.
			if bt.cmd == nil {
				combined = append(combined, []byte("\n\n... [middle output truncated from in-memory buffer; inspect task log for full output] ...\n\n")...)
			} else {
				combined = append(combined, '\n')
			}
			combined = append(combined, rawOut...)
			rawOut = combined
		}
	}
	summary := strings.TrimSpace(bt.formatSummary(rawOut))
	//Why: formatSummary parses structured JSONL (which can unescape \u0026, \", \\)
	// and reconstruct secrets that bypassed raw-stream redaction; re-apply the composed
	// redactor before caching, appending to bt.buf/logFile, or emitting notifications.
	if summary != "" && bt.redactFn != nil {
		summary = strings.TrimSpace(bt.redactFn(summary))
	}
	if summary != "" {
		//Why: Only subprocess tasks (*exec.Cmd) emit structured JSONL summaries with a
		// trusted header before "Final Output:". In-process tasks (e.g. sharded reviews)
		// write raw markdown where shard text could spoof a "Session ID:" line.
		if bt.cmd != nil && summary != strings.TrimSpace(string(rawOut)) {
			trustedSessionID = extractTrustedSummarySessionID(summary)
		}
		//Why: When formatSummary only wrapped non-JSONL crash output as raw fallback
		// text, skip caching renderedSummary and avoid appending a duplicate synthetic
		// wrapper into bt.buf/logFile so total_bytes and tail_bytes reflect clean task output.
		if !isRawFallbackSummary(summary, rawOut) {
			renderedSummary = summary
			//Why: In-process tasks (such as serial sharded reviews) already write their
			// final markdown report directly to bt.buf; re-appending a synthetic summary
			// block would double the report in WaitBG output and logs.
			if bt.cmd != nil && summary != strings.TrimSpace(string(rawOut)) {
				// bt.buf.Write tees to bt.logFile automatically when a log file is attached.
				_, _ = bt.buf.Write([]byte("\n\n=== SUBAGENT SUMMARY ===\n" + summary + "\n"))
				bt.buf.Flush()
			}
		}
		outputTail = truncateUTF8(summary, notifyTailBytes)
	}
	return outputTail, trustedSessionID, renderedSummary
}

// summaryHasErrorStopReason inspects only the structured metadata header of a rendered
// subagent summary (before "\n\nFinal Output:\n") so prose quoting "Stop Reason: error"
// inside a successful review's final output cannot trigger a false failure.
// Why: Only accept lines belonging to the contiguous structured metadata header block
// at the top of a rendered summary so multiline or injected lines cannot forge
// Stop Reason or Session ID metadata.
func isTrustedSummaryHeaderLine(line string) bool {
	lower := strings.ToLower(line)
	return strings.HasPrefix(lower, "status: ") ||
		strings.HasPrefix(lower, "session id: ") ||
		strings.HasPrefix(lower, "stop reason: ") ||
		strings.HasPrefix(lower, "tool calls: ") ||
		strings.HasPrefix(lower, "error: ")
}

func summaryHasErrorStopReason(summary string) bool {
	if strings.TrimSpace(summary) == "" || strings.HasPrefix(summary, "Final Output:\n") {
		return false
	}
	for _, rawLine := range strings.Split(summary, "\n") {
		line := strings.TrimSpace(rawLine)
		if !isTrustedSummaryHeaderLine(line) {
			break
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "stop reason: ") {
			return strings.TrimSpace(strings.TrimPrefix(lower, "stop reason: ")) == "error"
		}
	}
	return false
}

// summaryHasWritePolicyFailure detects server-appended write-policy enforcement or
// violation footers at the end of a rendered subagent summary so a scoped dispatch
// that violated its write boundary or failed rollback cannot report BGStatusCompleted.
func summaryHasWritePolicyFailure(summary string) bool {
	trimmed := strings.TrimSpace(summary)
	if trimmed == "" {
		return false
	}
	for _, marker := range []string{
		"=== WRITE POLICY ENFORCEMENT FAILED ===",
		"=== POLICY VIOLATION (INCOMPLETE ROLLBACK) ===",
		"=== POLICY VIOLATION (ROLLED BACK) ===",
	} {
		idx := strings.LastIndex(trimmed, marker)
		if idx < 0 {
			continue
		}
		//Why: Require the marker to start on its own line and carry the structured
		// `policy_violation: true` field immediately after so prose quoting fails closed.
		if idx > 0 && trimmed[idx-1] != '\n' {
			continue
		}
		tail := trimmed[idx:]
		if strings.HasPrefix(tail, marker+"\npolicy_violation: true") {
			return true
		}
	}
	return false
}

func (m *Manager) notifyBGTaskCompletion(snap BGTaskInfo, bt *bgTask, now time.Time, duration time.Duration, outputTail string) {
	if m.notifyPolicy.shouldNotify(snap.Kind, duration, bt.notifyOverride) {
		m.dispatchNotification(notify.TaskCompletionEvent{
			TaskID:           snap.ID,
			Kind:             string(snap.Kind),
			Project:          snap.Project,
			WorkDir:          snap.WorkDir,
			Command:          snap.Command,
			Status:           string(snap.Status),
			ExitCode:         snap.ExitCode,
			HeadSHA:          snap.HeadSHA,
			StartedAt:        snap.StartedAt,
			FinishedAt:       now,
			LogPath:          snap.LogPath,
			WorkflowGuidance: snap.WorkflowGuidance,
			OutputTail:       outputTail,
		})
		return
	}
	slog.Debug("suppressed background task notification by policy",
		"task_id", snap.ID,
		"kind", snap.Kind,
		"duration_ms", duration.Milliseconds(),
	)
}

// pruneFinishedLocked evicts the oldest completed/failed/killed/timed-out tasks when
// finished tasks exceed MaxRetainedBGTasks, freeing their in-memory sliding buffers.
// CleanExpiredBGTasks removes finished background tasks whose completion time exceeds
// Limits.BGTaskRetention. Running tasks are never removed.
func (m *Manager) CleanExpiredBGTasks(now time.Time) int {
	if m.limits.BGTaskRetention <= 0 {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cleanExpiredBGTasksLocked(now)
}

func (m *Manager) cleanExpiredBGTasksLocked(now time.Time) int {
	if m.limits.BGTaskRetention <= 0 {
		return 0
	}
	cutoff := now.Add(-m.limits.BGTaskRetention)
	removed := 0
	for id, bt := range m.tasks {
		bt.mu.Lock()
		//Why: Only terminal tasks (not queued or running) are eligible for retention expiry.
		finished := isTerminalBGStatus(bt.info.Status)
		ts := bt.info.StartedAt
		if bt.info.FinishedAt != nil {
			ts = *bt.info.FinishedAt
		}
		bt.mu.Unlock()
		if finished && ts.Before(cutoff) {
			delete(m.tasks, id)
			m.invalidateVerifiedEvidenceForTaskLocked(id)
			removed++
		}
	}
	m.pruneVerifiedEvidenceLocked(now)
	return removed
}

func (m *Manager) pruneFinishedLocked() {
	m.cleanExpiredBGTasksLocked(time.Now())
	if m.limits.MaxRetainedBGTasks <= 0 {
		return
	}
	type finishedEntry struct {
		id         string
		finishedAt time.Time
	}
	var finished []finishedEntry
	for id, bt := range m.tasks {
		bt.mu.Lock()
		//Why: Exclude BGStatusQueued as well as BGStatusRunning so live queued tasks are never evicted.
		if isTerminalBGStatus(bt.info.Status) {
			ts := bt.info.StartedAt
			if bt.info.FinishedAt != nil {
				ts = *bt.info.FinishedAt
			}
			finished = append(finished, finishedEntry{id: id, finishedAt: ts})
		}
		bt.mu.Unlock()
	}
	if len(finished) <= m.limits.MaxRetainedBGTasks {
		return
	}
	sort.Slice(finished, func(i, j int) bool {
		return finished[i].finishedAt.Before(finished[j].finishedAt)
	})
	evictCount := len(finished) - m.limits.MaxRetainedBGTasks
	for i := 0; i < evictCount; i++ {
		evictedID := finished[i].id
		delete(m.tasks, evictedID)
		m.invalidateVerifiedEvidenceForTaskLocked(evictedID)
	}
}

// activeLogPaths returns the set of task log file paths currently written by
// either running background tasks or in-flight spilled synchronous commands.
// Why: Sync commands that spill >4 MiB to disk write to task_log_dir too; both
// CleanExpiredLogs and RunRuntimeGC(GCScopeExpiredLogs) must exempt them alongside
// active background task logs so GC cannot delete an in-flight sync log.
func (m *Manager) activeLogPaths() map[string]struct{} {
	activeLogs := make(map[string]struct{})
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, bt := range m.tasks {
		bt.mu.Lock()
		if bt.info.Status == BGStatusRunning && bt.info.LogPath != "" {
			activeLogs[bt.info.LogPath] = struct{}{}
		}
		bt.mu.Unlock()
	}
	for p := range m.activeSyncLogs {
		activeLogs[p] = struct{}{}
	}
	return activeLogs
}

// extractTrustedSummarySessionID parses "Session ID: <id>" strictly from the
// trusted metadata header of a subagent summary, stopping before "Final Output:".
// Why: Scanning the full rendered log with strings.LastIndex("Session ID: ") allowed
// untrusted subagent output after "Final Output:" to spoof the dashboard session_id.
func extractTrustedSummarySessionID(summary string) string {
	const prefix = "Session ID: "
	for _, rawLine := range strings.Split(summary, "\n") {
		line := strings.TrimSpace(rawLine)
		if !isTrustedSummaryHeaderLine(line) {
			break
		}
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

// CleanExpiredLogs removes task log files in task_log_dir older than TaskLogRetention,
// preserving any logs currently written by active background tasks or spilled sync commands.
func (m *Manager) CleanExpiredLogs(now time.Time) int {
	logDir := m.output.LogDir()
	if logDir == "" || m.limits.TaskLogRetention <= 0 {
		return 0
	}

	activeLogs := m.activeLogPaths()

	entries, err := os.ReadDir(logDir)
	if err != nil {
		return 0
	}

	cutoff := now.Add(-m.limits.TaskLogRetention)
	removed := 0
	var removedPaths map[string]struct{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		fullPath := filepath.Join(logDir, entry.Name())
		if _, active := activeLogs[fullPath]; active {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.ModTime().Before(cutoff) {
			//Why: Match runtime_ops_gc.go by using RemoveTaskLogNoFollow so expired log
			// cleanup refuses symlink swaps between ReadDir/Info and unlink.
			if rmErr := security.RemoveTaskLogNoFollow(fullPath); rmErr == nil {
				removed++
				if removedPaths == nil {
					removedPaths = make(map[string]struct{})
				}
				removedPaths[fullPath] = struct{}{}
			}
		}
	}
	m.mu.Lock()
	m.pruneSpilledLogsByPathLocked(removedPaths, cutoff)
	m.mu.Unlock()
	return removed
}

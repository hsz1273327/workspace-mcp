package task

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// InProcessBGOptions configures a tracked background task driven by a Go function
// (such as serial multi-shard review_code orchestration) instead of a single *exec.Cmd.
// Why: Serial shard execution spawns and reaps multiple child subprocesses sequentially
// while presenting one unified task_id, one persisted log file, one kill handle, and
// one completion notification email to callers.
type InProcessBGOptions struct {
	IDPrefix             string
	Kind                 BGTaskKind
	Project              string
	RepoRoot             string
	WorkDir              string
	CommandLabel         string
	HeadSHA              string
	WorkflowGuidance     string
	WorkflowGuidanceFn   func() string
	RuntimeMode          runtime.Mode
	Timeout              time.Duration
	ReadOnly             bool
	AllowDuringRepoWrite bool
	Run                  func(ctx context.Context, out io.Writer) (exitCode int, err error)
	Redact               func([]byte) []byte
	RedactMaxLen         int
	FormatSummary        func([]byte) string
	OnComplete           func(BGStatus)
}

// StartInProcessBG registers and executes opts.Run under Manager's task tracking,
// secret redaction, log persistence, shutdown cancellation, and completion notifications.
func (m *Manager) StartInProcessBG(opts InProcessBGOptions) (*BGTaskInfo, error) {
	if m == nil {
		return nil, errors.New("task manager is nil")
	}
	if opts.Run == nil {
		return nil, errors.New("in-process background task run callback is required")
	}
	prefix := strings.TrimSpace(opts.IDPrefix)
	if prefix == "" {
		prefix = "bg"
	}
	kind := opts.Kind
	if kind == "" {
		if prefix == "rev" {
			kind = BGTaskKindReview
		} else {
			kind = BGTaskKindExternal
		}
	}
	repoRoot := strings.TrimSpace(opts.RepoRoot)
	id := fmt.Sprintf("%s-%d", prefix, m.seq.Add(1))
	execID := fmt.Sprintf("%s-%d", id, time.Now().UnixNano())

	commitBG, releaseBG, err := m.reserveBGSlot(id, repoRoot, opts.ReadOnly, func() error {
		if repoRoot == "" {
			return nil
		}
		projectLabel := strings.TrimSpace(opts.Project)
		if projectLabel == "" {
			projectLabel = repoRoot
		}
		if m.activeLifecycle[repoRoot] > 0 {
			return fmt.Errorf("cannot start background task for %q while a Dev Container lifecycle operation is in progress", projectLabel)
		}
		if m.activeScopedDispatch[repoRoot] > 0 {
			return fmt.Errorf("cannot start background task for %q while a role-scoped subagent dispatch is active", projectLabel)
		}
		if !opts.ReadOnly && !opts.AllowDuringRepoWrite {
			if err := m.activeRepoWriteErrorLocked(repoRoot, projectLabel); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer releaseBG()

	effTimeout := m.resolveBGTimeout(opts.Timeout, 0)
	taskCtx, cancel := context.WithTimeout(m.baseContext(), effTimeout)
	taskCtx = context.WithValue(taskCtx, externalBGTaskIDContextKey{}, id)

	var onComplete func(BGStatus)
	if opts.OnComplete != nil {
		raw := opts.OnComplete
		var once sync.Once
		onComplete = func(status BGStatus) { once.Do(func() { raw(status) }) }
	}

	var (
		logFile *os.File
		logPath string
	)
	cleanupOnFailure := func(status BGStatus) {
		cancel()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		if logPath != "" {
			_ = security.RemoveTaskLogNoFollow(logPath)
			logPath = ""
		}
		if onComplete != nil {
			onComplete(status)
		}
	}

	if m.output.LogDir() != "" {
		f, lp, openErr := m.output.OpenTaskLog(id)
		if openErr != nil {
			cleanupOnFailure(m.classifyPreStartFailureStatus(taskCtx))
			return nil, fmt.Errorf("create background log file: %w", openErr)
		}
		logFile = f
		logPath = lp
	}

	if preStatus, preErr := m.checkBGPreStartGate(taskCtx); preErr != nil {
		cleanupOnFailure(preStatus)
		return nil, preErr
	}

	redactFn, redactMaxLen := m.composeBGRedactor(opts.Redact, opts.RedactMaxLen)
	buf := newLockedBuffer(maxBGMemoryBytes, logFile)
	var writer io.Writer = buf
	var flushFn func()
	var redactStr func(string) string
	if redactFn != nil {
		rw := newRedactingWriter(buf, redactFn, redactMaxLen)
		writer = rw
		flushFn = func() { _ = rw.Flush() }
		redactStr = func(s string) string { return string(redactFn([]byte(s))) }
	}

	rtMode := opts.RuntimeMode
	if rtMode == "" {
		rtMode = runtime.ModeDirect
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:               id,
			Kind:             kind,
			Project:          opts.Project,
			WorkDir:          opts.WorkDir,
			Command:          opts.CommandLabel,
			RuntimeMode:      rtMode,
			HeadSHA:          opts.HeadSHA,
			Status:           BGStatusRunning,
			StartedAt:        time.Now(),
			LogPath:          logPath,
			WorkflowGuidance: opts.WorkflowGuidance,
		},
		execID:        execID,
		repoRoot:      repoRoot,
		readOnly:      opts.ReadOnly,
		buf:           buf,
		logFile:       logFile,
		flushFn:       flushFn,
		redactFn:      redactStr,
		formatSummary: opts.FormatSummary,
		cancel:        cancel,
		onComplete:    onComplete,
		doneCh:        make(chan struct{}),
	}
	if err := commitBG(id, bt); err != nil {
		cleanupOnFailure(BGStatusFailed)
		return nil, err
	}
	// Why: Evaluate WorkflowGuidanceFn only after commitBG succeeds and before
	// watchInProcessBGTask starts so failed admissions never mutate side-effecting
	// counters and completion notifications always observe the resolved copy.
	if resolved := evalWorkflowGuidance(id, opts.WorkflowGuidanceFn); resolved != "" {
		bt.mu.Lock()
		bt.info.WorkflowGuidance = resolved
		bt.mu.Unlock()
	}

	snap := bt.snapshot()
	go m.watchInProcessBGTask(taskCtx, bt, writer, opts.Run)
	return &snap, nil
}

// evalWorkflowGuidance invokes a post-commitBG guidance callback with panic
// isolation.
// Why: Once commitBG succeeds, the task is registered in bgWG and (for external
// commands) the child process has already started; an unrecovered panic before
// launching the watcher goroutine would leak bgWG, leave doneCh unclosed, and
// block Drain/Shutdown indefinitely.
func evalWorkflowGuidance(taskID string, fn func() string) (resolved string) {
	if fn == nil {
		return ""
	}
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("WorkflowGuidanceFn panicked; continuing without dynamic guidance",
				"task_id", taskID,
				"panic", r,
			)
			resolved = ""
		}
	}()
	return fn()
}

func (m *Manager) watchInProcessBGTask(taskCtx context.Context, bt *bgTask, out io.Writer, run func(context.Context, io.Writer) (int, error)) {
	if bt.trackedInBGWG {
		defer m.bgWG.Done()
	}
	defer bt.cancel()
	closeLog := func() {
		if bt.logFile != nil {
			_ = bt.logFile.Close()
			bt.logFile = nil
		}
	}
	defer closeLog()

	exitCode, runErr := runInProcessWithRecovery(taskCtx, out, run)
	finishedAt := time.Now()
	//Why: Snapshot runCompleted, killRequested, and deadline state immediately under
	// bt.mu upon run() returning. Comparing monotonic finishedAt against killRequestedAt
	// and taskCtx.Deadline() ensures a KillBG or deadline arriving in the narrow window
	// between run() returning and acquiring bt.mu cannot flip a clean completion into
	// BGStatusKilled or BGStatusTimedOut.
	bt.mu.Lock()
	bt.runCompleted = true
	wasKilled := bt.killRequested && (runErr != nil || exitCode != 0 || bt.killRequestedAt.IsZero() || bt.killRequestedAt.Before(finishedAt))
	deadline, hasDeadline := taskCtx.Deadline()
	timedOut := errors.Is(runErr, context.DeadlineExceeded) ||
		(hasDeadline && !finishedAt.Before(deadline) && errors.Is(taskCtx.Err(), context.DeadlineExceeded))
	logPath := bt.info.LogPath
	bt.mu.Unlock()

	if bt.flushFn != nil {
		bt.flushFn()
	}
	now := time.Now()

	finalStatus := classifyInProcessBGTerminalStatus(runErr, exitCode, wasKilled, timedOut)
	outputTail, trustedSessionID, renderedSummary := finalizeBGTaskSummary(bt, logPath)

	//Why: Run completion hooks (e.g. review worktree cleanup and repo lock release)
	// BEFORE publishing terminal status and closing doneCh so callers waking from
	// WaitBG never race with cleanup.
	if bt.onComplete != nil {
		bt.onComplete(finalStatus)
	}
	closeLog()
	if logErr := bt.buf.LogWriteErr(); logErr != nil {
		slog.Warn("background task log persistence failed", "task_id", bt.info.ID, "log_path", logPath, "error", logErr)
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

	m.mu.Lock()
	m.pruneFinishedLocked()
	m.mu.Unlock()

	duration := now.Sub(snap.StartedAt)
	m.notifyBGTaskCompletion(snap, bt, now, duration, outputTail)
	close(bt.doneCh)
	if m.router != nil {
		m.router.TouchDevContainerIfTracked(bt.repoRoot)
	}
}

// Why: In-process Run callbacks execute inside the MCP server process; recovering
// panics converts them into normal task failures so OnComplete (worktree cleanup,
// repo lock release), log closing, and doneCh signaling always execute.
func runInProcessWithRecovery(ctx context.Context, out io.Writer, run func(context.Context, io.Writer) (int, error)) (exitCode int, runErr error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("in-process background task panicked", "panic", r)
			if out != nil {
				_, _ = fmt.Fprintf(out, "\nin-process task panicked: %v\n", r)
			}
			exitCode = 1
			runErr = fmt.Errorf("in-process task panicked: %v", r)
		}
	}()
	return run(ctx, out)
}

// Why: Unlike *exec.Cmd tasks where Wait() always returns a non-nil error for non-zero
// exit codes, in-process Run callbacks may return (nonZero, nil) for logical failures
// (e.g. incomplete sharded reviews) or swallow ctx.Err(). Checking wasKilled/timedOut
// before exitCode/runErr ensures cancellation, timeout, and failure statuses are never
// masked as BGStatusCompleted.
func classifyInProcessBGTerminalStatus(runErr error, exitCode int, wasKilled, timedOut bool) BGStatus {
	switch {
	case wasKilled:
		return BGStatusKilled
	case timedOut || errors.Is(runErr, context.DeadlineExceeded):
		return BGStatusTimedOut
	case runErr != nil || exitCode != 0:
		return BGStatusFailed
	default:
		return BGStatusCompleted
	}
}

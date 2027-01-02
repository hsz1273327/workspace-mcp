package task

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const taskRunIDEnv = "WORKSPACE_MCP_TASK_RUN_ID"

// attachDirectTaskRunTag injects a unique per-execution env marker on direct-mode
// commands so procutil.KillTaggedProcesses can reap descendants that detach into a
// new session/process group via setsid/setpgid.
func attachDirectTaskRunTag(cmd *exec.Cmd, runTag string) {
	if cmd == nil || strings.TrimSpace(runTag) == "" {
		return
	}
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = security.SetEnvPairs(env, [][2]string{{taskRunIDEnv, runTag}})
}

// bgPreparedCmd holds the command and cleanup hooks returned by a launcher's Prepare callback.
type bgPreparedCmd struct {
	Cmd                *exec.Cmd
	RuntimeMode        runtime.Mode
	CustomCancel       func()
	TempDir            string
	CleanupPreStart    func()
	Redact             func([]byte) []byte
	RedactMaxLen       int
	UseRedactingWriter bool
	WrapOutput         func(dst io.Writer) WriteFlusher
	FormatSummary      func([]byte) string
	BeforeReap         func()
	OnReaped           func()
	OnComplete         func(BGStatus)
	OnStartError       func(cmd *exec.Cmd, err error) error
}

// bgLaunchSpec parameterizes the unified background task supervisor launch primitive.
type bgLaunchSpec struct {
	IDPrefix           string
	Kind               BGTaskKind
	Project            string
	RepoRoot           string
	WorkDir            string
	CommandLabel       string
	HeadSHA            string
	WorkflowGuidance   string
	WorkflowGuidanceFn func() string
	ReadOnly           bool
	Timeout            time.Duration
	DefaultTimeout     time.Duration
	NotifyOverride     *bool
	ExtraCheckLocked   func() error
	// Reserve overrides default reserveBGSlotWithID (used by DevContainer lifecycle tasks
	// that must atomically acquire activeLifecycle alongside the BG slot).
	Reserve func(id string) (commit func(id string, bt *bgTask) error, release func(), err error)
	// Prepare constructs the child command under the derived taskCtx.
	Prepare func(ctx context.Context, id, execID string) (*bgPreparedCmd, error)
	// OnStarted is an optional debug-logging hook called right before watchBGTask starts.
	OnStarted func(info BGTaskInfo)
}

// launchBGTask is the single unified TaskLifecycle/Supervisor launch primitive shared by
// all five background task launchers (StartBG, StartExternalBG, startDevContainerLifecycleBG,
// startCloneBG, and startGitWorkflowBG). It enforces identical reservation, shutdownCtx derivation,
// Prepare, pre-Start shutdown/context gate, atomic WaitGroup handoff, watch, and failure cleanup.
func (m *Manager) launchBGTask(spec bgLaunchSpec) (*BGTaskInfo, error) {
	if m == nil {
		return nil, errors.New("task manager is nil")
	}
	if spec.Prepare == nil {
		return nil, errors.New("background task prepare callback is required")
	}

	prefix := strings.TrimSpace(spec.IDPrefix)
	if prefix == "" {
		prefix = "bg"
	}
	id := fmt.Sprintf("%s-%d", prefix, m.seq.Add(1))
	execID := fmt.Sprintf("%s-%d", id, time.Now().UnixNano())
	repoRoot := strings.TrimSpace(spec.RepoRoot)

	commitBG, releaseBG, err := m.reserveBGSlotForSpec(spec, id, repoRoot)
	if err != nil {
		return nil, err
	}
	defer releaseBG()

	effTimeout := m.resolveBGTimeout(spec.Timeout, spec.DefaultTimeout)
	taskCtx, cancel := context.WithTimeout(m.baseContext(), effTimeout)
	taskCtx = context.WithValue(taskCtx, externalBGTaskIDContextKey{}, id)

	prep, err := spec.Prepare(taskCtx, id, execID)
	if err != nil {
		cancel()
		return nil, err
	}
	if prep == nil || prep.Cmd == nil {
		cancel()
		cleanupNilPreparedCmd(prep)
		return nil, errors.New("background task prepare returned nil command")
	}

	cmd := prep.Cmd
	customCancel, cleanupPreStart, onComplete := wrapBGPreparedHooks(prep)

	var (
		logFile   *os.File
		logPath   string
		handedOff bool
	)
	cleanupOnFailure := func(status BGStatus) {
		if handedOff {
			return
		}
		handedOff = true
		cancel()
		if customCancel != nil {
			customCancel()
		}
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		if logPath != "" {
			_ = security.RemoveTaskLogNoFollow(logPath)
			logPath = ""
		}
		if prep.TempDir != "" {
			_ = os.RemoveAll(prep.TempDir)
		}
		if cleanupPreStart != nil {
			cleanupPreStart()
		}
		if onComplete != nil {
			onComplete(status)
		}
	}

	if m.output.LogDir() != "" {
		//Why: Route background task log creation through OutputProcessor.OpenTaskLog (pinned
		// os.Root + O_CREATE|O_EXCL, no symlink follow) and assign logPath only after open
		// succeeds so cleanupOnFailure never deletes a pre-existing directory or symlink.
		f, lp, openErr := m.output.OpenTaskLog(id)
		if openErr != nil {
			cleanupOnFailure(m.classifyPreStartFailureStatus(taskCtx))
			return nil, fmt.Errorf("create background log file: %w", openErr)
		}
		logFile = f
		logPath = lp
	}

	buf, redacting, outputWrapper, redactFn := m.configureBGCommandIO(cmd, prep, customCancel, logFile)

	if preStatus, preErr := m.checkBGPreStartGate(taskCtx); preErr != nil {
		cleanupOnFailure(preStatus)
		return nil, preErr
	}

	rtMode := prep.RuntimeMode
	if rtMode == "" {
		rtMode = runtime.ModeDirect
	}
	if rtMode == runtime.ModeDirect {
		attachDirectTaskRunTag(cmd, execID)
	}

	if err := cmd.Start(); err != nil {
		cleanupOnFailure(m.classifyPreStartFailureStatus(taskCtx))
		if prep.OnStartError != nil {
			return nil, prep.OnStartError(cmd, err)
		}
		return nil, wrapErrCode(errcode.ExecFailed, "start background command failed", fmt.Errorf("start background command: %w", err))
	}

	bt := buildLaunchedBGTask(spec, prep, bgTaskLaunchArtifacts{
		id:              id,
		execID:          execID,
		repoRoot:        repoRoot,
		logPath:         logPath,
		rtMode:          rtMode,
		cmd:             cmd,
		cancel:          cancel,
		customCancel:    customCancel,
		cleanupPreStart: cleanupPreStart,
		onComplete:      onComplete,
		buf:             buf,
		logFile:         logFile,
		redacting:       redacting,
		outputWrapper:   outputWrapper,
		redactFn:        redactFn,
	})

	handedOff = true
	if err := commitBG(id, bt); err != nil {
		return nil, err
	}
	// Why: Evaluate WorkflowGuidanceFn only after commitBG succeeds and before
	// watchBGTask starts so failed admissions/starts never mutate side-effecting
	// counters and completion notifications always observe the resolved copy.
	if resolved := evalWorkflowGuidance(id, spec.WorkflowGuidanceFn); resolved != "" {
		bt.mu.Lock()
		bt.info.WorkflowGuidance = resolved
		bt.mu.Unlock()
	}

	snap := bt.snapshot()
	if spec.OnStarted != nil {
		spec.OnStarted(snap)
	} else {
		slog.Debug("started background task",
			"task_id", id,
			"kind", spec.Kind,
			"project", spec.Project,
			"runtime_mode", rtMode,
			"work_dir", spec.WorkDir,
		)
	}

	go m.watchBGTask(taskCtx, bt)

	return &snap, nil
}

func (m *Manager) reserveBGSlotForSpec(spec bgLaunchSpec, id, repoRoot string) (commit func(id string, bt *bgTask) error, release func(), err error) {
	if spec.Reserve != nil {
		return spec.Reserve(id)
	}
	return m.reserveBGSlot(id, repoRoot, spec.ReadOnly, spec.ExtraCheckLocked)
}

func (m *Manager) resolveBGTimeout(timeout, defaultOverride time.Duration) time.Duration {
	defTimeout := defaultOverride
	if defTimeout <= 0 {
		defTimeout = m.limits.DefaultBGTimeout
	}
	if defTimeout <= 0 {
		defTimeout = 30 * time.Minute
	}
	return clampTimeout(timeout, defTimeout, m.limits.MaxBGTimeout)
}

func cleanupNilPreparedCmd(prep *bgPreparedCmd) {
	if prep == nil {
		return
	}
	if prep.CustomCancel != nil {
		prep.CustomCancel()
	}
	if prep.TempDir != "" {
		_ = os.RemoveAll(prep.TempDir)
	}
	if prep.CleanupPreStart != nil {
		prep.CleanupPreStart()
	}
	if prep.OnComplete != nil {
		prep.OnComplete(BGStatusFailed)
	}
}

func wrapBGPreparedHooks(prep *bgPreparedCmd) (customCancel func(), cleanupPreStart func(), onComplete func(BGStatus)) {
	if prep.CustomCancel != nil {
		//Why: Wrap customCancel in sync.Once so cancellation, kill, cleanupOnFailure,
		// abortUnregisteredBGTask, and post-exit quiesce paths can never invoke a caller's
		// cancel callback more than once even if it is not self-idempotent.
		rawCancel := prep.CustomCancel
		var cancelOnce sync.Once
		customCancel = func() { cancelOnce.Do(rawCancel) }
	}
	if prep.CleanupPreStart != nil {
		rawCleanup := prep.CleanupPreStart
		var cleanupOnce sync.Once
		cleanupPreStart = func() { cleanupOnce.Do(rawCleanup) }
	}
	if prep.OnComplete != nil {
		//Why: Wrap OnComplete in sync.Once so pre-Start failure, commitBG abort, and
		// watchBGTask completion can never invoke caller completion hooks twice.
		rawOnComplete := prep.OnComplete
		var completeOnce sync.Once
		onComplete = func(status BGStatus) { completeOnce.Do(func() { rawOnComplete(status) }) }
	}
	return customCancel, cleanupPreStart, onComplete
}

func (m *Manager) configureBGCommandIO(cmd *exec.Cmd, prep *bgPreparedCmd, customCancel func(), logFile *os.File) (*lockedBuffer, *redactingWriter, WriteFlusher, func([]byte) []byte) {
	hadCancel := cmd.Cancel != nil
	procutil.ConfigureManagedProcessGroup(cmd)
	//Why: ConfigureManagedProcessGroup clears cmd.Cancel so Go's default leader-only
	// Process.Kill cannot race watchBGTask. Because os/exec rejects setting cmd.Cancel
	// on commands without a context, we treat a non-nil cmd.Cancel from Prepare (hadCancel)
	// as the contract signal that cmd is context-backed and re-attach customCancel returning
	// os.ErrProcessDone so child-context cancellation (e.g. subagent.Engine.Drain) triggers
	// immediate process-group/container teardown without clobbering clean exits.
	if hadCancel && customCancel != nil {
		cmd.Cancel = func() error {
			customCancel()
			return os.ErrProcessDone
		}
	}

	var (
		buf           *lockedBuffer
		redacting     *redactingWriter
		outputWrapper WriteFlusher
	)
	redactFn, redactMaxLen := m.composeBGRedactor(prep.Redact, prep.RedactMaxLen)
	//Why: Route through the explicit redactingWriter -> WrapOutput -> lockedBuffer
	// pipeline whenever either UseRedactingWriter or WrapOutput is configured so
	// WrapOutput is never silently ignored and always runs downstream of redaction.
	if prep.UseRedactingWriter || prep.WrapOutput != nil {
		buf = newLockedBuffer(maxBGMemoryBytes, logFile)
		var writer io.Writer = buf
		//Why: Attach WrapOutput (e.g. JSONL log compactor) strictly DOWNSTREAM of
		// redactingWriter so every byte is scrubbed for literal and JSON-escaped
		// secrets before any line filtering, re-serialization, or truncation runs.
		if prep.WrapOutput != nil {
			if wrapped := prep.WrapOutput(writer); wrapped != nil {
				outputWrapper = wrapped
				writer = wrapped
			}
		}
		if redactFn != nil {
			redacting = newRedactingWriter(writer, redactFn, redactMaxLen)
			writer = redacting
		}
		cmd.Stdout = writer
		cmd.Stderr = writer
	} else {
		buf = newLockedBufferWithRedactor(maxBGMemoryBytes, logFile, redactFn, redactMaxLen)
		cmd.Stdout = buf
		cmd.Stderr = buf
	}
	return buf, redacting, outputWrapper, redactFn
}

// checkBGPreStartGate re-checks both shuttingDown and taskCtx.Err() immediately before
// cmd.Start() so shutdown races or pre-Start cancellations never launch a new child process.
// Snapshot both states before cleanupOnFailure invokes cancel() so a pre-Start timeout
// is accurately reported as BGStatusTimedOut rather than BGStatusKilled.
func (m *Manager) checkBGPreStartGate(taskCtx context.Context) (BGStatus, error) {
	if m.isShuttingDown() {
		return BGStatusKilled, errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	if ctxErr := taskCtx.Err(); ctxErr != nil {
		status := BGStatusKilled
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			status = BGStatusTimedOut
			return status, wrapErrCode(errcode.ExecTimeout, "background task timed out before start", ctxErr)
		}
		return status, ctxErr
	}
	return "", nil
}

type bgTaskLaunchArtifacts struct {
	id              string
	execID          string
	repoRoot        string
	logPath         string
	rtMode          runtime.Mode
	cmd             *exec.Cmd
	cancel          context.CancelFunc
	customCancel    func()
	cleanupPreStart func()
	onComplete      func(BGStatus)
	buf             *lockedBuffer
	logFile         *os.File
	redacting       *redactingWriter
	outputWrapper   WriteFlusher
	redactFn        func([]byte) []byte
}

func buildLaunchedBGTask(spec bgLaunchSpec, prep *bgPreparedCmd, a bgTaskLaunchArtifacts) *bgTask {
	//Why: Run CleanupPreStart (such as DevContainer override temp config cleanup) BEFORE
	// prevOnComplete (which releases activeLifecycle / repo locks), so concurrent same-repo
	// operations can never observe leftover temp artifacts after lock release.
	finalOnComplete := a.onComplete
	if a.cleanupPreStart != nil {
		prevOnComplete := finalOnComplete
		finalOnComplete = func(status BGStatus) {
			a.cleanupPreStart()
			if prevOnComplete != nil {
				prevOnComplete(status)
			}
		}
	}

	var summaryRedactFn func(string) string
	if a.redactFn != nil {
		summaryRedactFn = func(s string) string {
			return string(a.redactFn([]byte(s)))
		}
	}
	bt := &bgTask{
		info: BGTaskInfo{
			ID:               a.id,
			Kind:             spec.Kind,
			Project:          spec.Project,
			WorkDir:          spec.WorkDir,
			Command:          spec.CommandLabel,
			Status:           BGStatusRunning,
			StartedAt:        time.Now(),
			HeadSHA:          spec.HeadSHA,
			LogPath:          a.logPath,
			RuntimeMode:      a.rtMode,
			WorkflowGuidance: spec.WorkflowGuidance,
		},
		repoRoot:       a.repoRoot,
		execID:         a.execID,
		cmd:            a.cmd,
		readOnly:       spec.ReadOnly,
		cancel:         a.cancel,
		customCancel:   a.customCancel,
		formatSummary:  prep.FormatSummary,
		redactFn:       summaryRedactFn,
		buf:            a.buf,
		logFile:        a.logFile,
		tempDir:        prep.TempDir,
		doneCh:         make(chan struct{}),
		beforeReap:     prep.BeforeReap,
		onReaped:       prep.OnReaped,
		onComplete:     finalOnComplete,
		notifyOverride: cloneBoolPtr(spec.NotifyOverride),
	}
	if a.redacting != nil || a.outputWrapper != nil {
		bt.flushFn = func() {
			//Why: Flush redactingWriter first so its overlap tail passes through
			// secret redaction into outputWrapper before outputWrapper flushes any final line.
			if a.redacting != nil {
				_ = a.redacting.Flush()
			}
			if a.outputWrapper != nil {
				_ = a.outputWrapper.Flush()
			}
		}
	}
	return bt
}

// classifyPreStartFailureStatus maps a post-Prepare / pre-Start failure (such as log
// creation or cmd.Start) to the terminal BGStatus required by the supervisor shutdown
// contract.
// Why: Snapshot m.isShuttingDown() and taskCtx.Err() before cleanupOnFailure invokes
// cancel() so shutdown races report BGStatusKilled and deadline expiry reports
// BGStatusTimedOut rather than misreporting BGStatusFailed.
func (m *Manager) classifyPreStartFailureStatus(taskCtx context.Context) BGStatus {
	if m.isShuttingDown() {
		return BGStatusKilled
	}
	if ctxErr := taskCtx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return BGStatusTimedOut
		}
		return BGStatusKilled
	}
	return BGStatusFailed
}

// reserveBGSlotWithID atomically reserves a background-task concurrency slot under m.mu.
// Callers must defer release() and invoke commit(id, bt) once cmd.Start() succeeds;
// commit re-checks m.shuttingDown in the same critical section and terminates the
// child process group if Shutdown() raced with task startup.
func (m *Manager) reserveBGSlotWithID(taskID, repoRoot string, extraCheckLocked func() error) (commit func(id string, bt *bgTask) error, release func(), err error) {
	return m.reserveBGSlot(taskID, repoRoot, false, extraCheckLocked)
}

func (m *Manager) reserveBGSlot(taskID, repoRoot string, readOnly bool, extraCheckLocked func() error) (commit func(id string, bt *bgTask) error, release func(), err error) {
	trimmedRoot := strings.TrimSpace(repoRoot)
	trimmedTaskID := strings.TrimSpace(taskID)
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, nil, errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	if extraCheckLocked != nil {
		if checkErr := extraCheckLocked(); checkErr != nil {
			m.mu.Unlock()
			return nil, nil, checkErr
		}
	}
	active := 0
	for _, t := range m.tasks {
		t.mu.Lock()
		//Why: Queued tasks do not hold running execution slots; only BGStatusRunning consumes max_bg_tasks.
		if t.info.Status == BGStatusRunning {
			active++
		}
		t.mu.Unlock()
	}
	if m.limits.MaxBGTasks > 0 && active+m.pendingBG >= m.limits.MaxBGTasks {
		m.mu.Unlock()
		return nil, nil, errcode.Newf(errcode.QueueFull, "maximum concurrent background tasks (%d) reached", m.limits.MaxBGTasks)
	}
	m.pendingBG++
	if trimmedRoot != "" {
		if m.pendingBGRoots == nil {
			m.pendingBGRoots = make(map[string]int)
		}
		m.pendingBGRoots[trimmedRoot]++
		//Why: Track read-only pending BG launches as a subset of pendingBGRoots so
		// DevContainer lifecycle and scoped-dispatch gates still see pendingBGRoots > 0,
		// while concurrent repo writers do not spuriously fail fast during review Prepare.
		if readOnly {
			if m.pendingReadOnlyBGRoots == nil {
				m.pendingReadOnlyBGRoots = make(map[string]int)
			}
			m.pendingReadOnlyBGRoots[trimmedRoot]++
		}
		if trimmedTaskID != "" {
			if m.pendingBGTaskRoots == nil {
				m.pendingBGTaskRoots = make(map[string]string)
			}
			m.pendingBGTaskRoots[trimmedTaskID] = trimmedRoot
		}
	}
	m.pendingBGWG.Add(1)
	m.mu.Unlock()

	var pendingWGDone sync.Once
	finishPendingWG := func() { pendingWGDone.Do(func() { m.pendingBGWG.Done() }) }

	settled := false
	releaseLocked := func() {
		if !settled {
			m.pendingBG--
			if trimmedRoot != "" {
				m.pendingBGRoots[trimmedRoot]--
				if m.pendingBGRoots[trimmedRoot] <= 0 {
					delete(m.pendingBGRoots, trimmedRoot)
				}
				if readOnly {
					m.pendingReadOnlyBGRoots[trimmedRoot]--
					if m.pendingReadOnlyBGRoots[trimmedRoot] <= 0 {
						delete(m.pendingReadOnlyBGRoots, trimmedRoot)
					}
				}
				if trimmedTaskID != "" {
					delete(m.pendingBGTaskRoots, trimmedTaskID)
				}
			}
			settled = true
		}
	}
	release = func() {
		m.mu.Lock()
		releaseLocked()
		m.mu.Unlock()
		finishPendingWG()
	}
	commit = func(id string, bt *bgTask) error {
		m.mu.Lock()
		releaseLocked()
		if m.shuttingDown {
			m.mu.Unlock()
			//Why: Wait until any container-side exec cleanup and abortUnregisteredBGTask
			// (including cmd.Wait and OnComplete) finish before releasing pendingBGWG so
			// Drain/ShutdownWithStatus never reports drained=true while abort cleanup is in flight.
			if bt != nil && bt.info.RuntimeMode == runtime.ModeDevContainer {
				m.cleanupDevContainerExec(bt.repoRoot, bt.execID)
			}
			abortUnregisteredBGTask(bt)
			finishPendingWG()
			return errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
		}
		bt.trackedInBGWG = true
		m.bgWG.Add(1)
		m.tasks[id] = bt
		m.pruneFinishedLocked()
		m.mu.Unlock()
		finishPendingWG()
		return nil
	}
	return commit, release, nil
}

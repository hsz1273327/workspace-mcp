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
	"syscall"
	"time"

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
	FormatSummary      func([]byte) string
	BeforeReap         func()
	OnReaped           func()
	OnComplete         func(BGStatus)
	OnStartError       func(cmd *exec.Cmd, err error) error
}

// bgLaunchSpec parameterizes the unified background task supervisor launch primitive.
type bgLaunchSpec struct {
	IDPrefix         string
	Kind             BGTaskKind
	Project          string
	RepoRoot         string
	WorkDir          string
	CommandLabel     string
	ReadOnly         bool
	Timeout          time.Duration
	DefaultTimeout   time.Duration
	NotifyOverride   *bool
	ExtraCheckLocked func() error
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

	var (
		commitBG  func(id string, bt *bgTask) error
		releaseBG func()
		err       error
	)
	if spec.Reserve != nil {
		commitBG, releaseBG, err = spec.Reserve(id)
	} else {
		commitBG, releaseBG, err = m.reserveBGSlot(id, repoRoot, spec.ReadOnly, spec.ExtraCheckLocked)
	}
	if err != nil {
		return nil, err
	}
	defer releaseBG()

	defTimeout := spec.DefaultTimeout
	if defTimeout <= 0 {
		defTimeout = m.limits.DefaultBGTimeout
	}
	if defTimeout <= 0 {
		defTimeout = 30 * time.Minute
	}
	effTimeout := clampTimeout(spec.Timeout, defTimeout, m.limits.MaxBGTimeout)
	taskCtx, cancel := context.WithTimeout(m.baseContext(), effTimeout)
	taskCtx = context.WithValue(taskCtx, externalBGTaskIDContextKey{}, id)

	prep, err := spec.Prepare(taskCtx, id, execID)
	if err != nil {
		cancel()
		return nil, err
	}
	if prep == nil || prep.Cmd == nil {
		cancel()
		if prep != nil {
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
		return nil, errors.New("background task prepare returned nil command")
	}

	cmd := prep.Cmd
	customCancel := prep.CustomCancel
	if customCancel != nil {
		//Why: Wrap customCancel in sync.Once so cancellation, kill, cleanupOnFailure,
		// abortUnregisteredBGTask, and post-exit quiesce paths can never invoke a caller's
		// cancel callback more than once even if it is not self-idempotent.
		rawCancel := customCancel
		var cancelOnce sync.Once
		customCancel = func() { cancelOnce.Do(rawCancel) }
	}
	cleanupPreStart := prep.CleanupPreStart
	if cleanupPreStart != nil {
		rawCleanup := cleanupPreStart
		var cleanupOnce sync.Once
		cleanupPreStart = func() { cleanupOnce.Do(rawCleanup) }
	}
	onComplete := prep.OnComplete
	if onComplete != nil {
		//Why: Wrap OnComplete in sync.Once so pre-Start failure, commitBG abort, and
		// watchBGTask completion can never invoke caller completion hooks twice.
		rawOnComplete := onComplete
		var completeOnce sync.Once
		onComplete = func(status BGStatus) { completeOnce.Do(func() { rawOnComplete(status) }) }
	}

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
			cleanupOnFailure(BGStatusFailed)
			return nil, fmt.Errorf("create background log file: %w", openErr)
		}
		logFile = f
		logPath = lp
	}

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
		buf       *lockedBuffer
		redacting *redactingWriter
	)
	redactFn, redactMaxLen := m.composeBGRedactor(prep.Redact, prep.RedactMaxLen)
	if prep.UseRedactingWriter {
		buf = newLockedBuffer(maxBGMemoryBytes, logFile)
		var writer io.Writer = buf
		if redactFn != nil {
			redacting = newRedactingWriter(buf, redactFn, redactMaxLen)
			writer = redacting
		}
		cmd.Stdout = writer
		cmd.Stderr = writer
	} else {
		buf = newLockedBufferWithRedactor(maxBGMemoryBytes, logFile, redactFn, redactMaxLen)
		cmd.Stdout = buf
		cmd.Stderr = buf
	}

	//Why: Re-check both shuttingDown and taskCtx.Err() immediately before cmd.Start() so
	// shutdown races or pre-Start cancellations never launch a new child process across
	// any of the five background launchers.
	// Snapshot both states before cleanupOnFailure invokes cancel() so a pre-Start timeout
	// is accurately reported as BGStatusTimedOut rather than BGStatusKilled.
	wasShuttingDown := m.isShuttingDown()
	ctxErr := taskCtx.Err()
	if wasShuttingDown {
		cleanupOnFailure(BGStatusKilled)
		return nil, errors.New("task manager is shutting down")
	}
	if ctxErr != nil {
		status := BGStatusKilled
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			status = BGStatusTimedOut
		}
		cleanupOnFailure(status)
		return nil, ctxErr
	}

	rtMode := prep.RuntimeMode
	if rtMode == "" {
		rtMode = runtime.ModeDirect
	}
	if rtMode == runtime.ModeDirect {
		attachDirectTaskRunTag(cmd, execID)
	}

	if err := cmd.Start(); err != nil {
		cleanupOnFailure(BGStatusFailed)
		if prep.OnStartError != nil {
			return nil, prep.OnStartError(cmd, err)
		}
		return nil, fmt.Errorf("start background command: %w", err)
	}

	//Why: Run CleanupPreStart (such as DevContainer override temp config cleanup) BEFORE
	// prevOnComplete (which releases activeLifecycle / repo locks), so concurrent same-repo
	// operations can never observe leftover temp artifacts after lock release.
	finalOnComplete := onComplete
	if cleanupPreStart != nil {
		prevOnComplete := finalOnComplete
		finalOnComplete = func(status BGStatus) {
			cleanupPreStart()
			if prevOnComplete != nil {
				prevOnComplete(status)
			}
		}
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:          id,
			Kind:        spec.Kind,
			Project:     spec.Project,
			WorkDir:     spec.WorkDir,
			Command:     spec.CommandLabel,
			Status:      BGStatusRunning,
			StartedAt:   time.Now(),
			LogPath:     logPath,
			RuntimeMode: rtMode,
		},
		repoRoot:       repoRoot,
		execID:         execID,
		cmd:            cmd,
		readOnly:       spec.ReadOnly,
		cancel:         cancel,
		customCancel:   customCancel,
		formatSummary:  prep.FormatSummary,
		buf:            buf,
		logFile:        logFile,
		tempDir:        prep.TempDir,
		doneCh:         make(chan struct{}),
		beforeReap:     prep.BeforeReap,
		onReaped:       prep.OnReaped,
		onComplete:     finalOnComplete,
		notifyOverride: cloneBoolPtr(spec.NotifyOverride),
	}
	if redacting != nil {
		bt.flushFn = func() { _ = redacting.Flush() }
	}

	handedOff = true
	if err := commitBG(id, bt); err != nil {
		return nil, err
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
		return nil, nil, errors.New("task manager is shutting down")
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
		if t.info.Status == BGStatusRunning {
			active++
		}
		t.mu.Unlock()
	}
	if m.limits.MaxBGTasks > 0 && active+m.pendingBG >= m.limits.MaxBGTasks {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("maximum concurrent background tasks (%d) reached", m.limits.MaxBGTasks)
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
			return errors.New("task manager is shutting down")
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

// reserveDevContainerLifecycleBGSlot atomically checks that no sync, BG, or lifecycle
// operation is active on repoRoot, reserves a BG slot, and marks repoRoot as undergoing
// a Dev Container lifecycle operation until either release() (on startup failure) or
// releaseLifecycle() (on task completion/abort) is called.
func (m *Manager) reserveDevContainerLifecycleBGSlot(repoRoot, project, act string) (commit func(id string, bt *bgTask) error, release func(), releaseLifecycle func(), err error) {
	trimmedRoot := strings.TrimSpace(repoRoot)
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, nil, nil, errors.New("task manager is shutting down")
	}
	if trimmedRoot != "" {
		if m.activeLifecycle[trimmedRoot] > 0 || m.activeSync[trimmedRoot] > 0 || m.activeScopedDispatch[trimmedRoot] > 0 || m.pendingBGRoots[trimmedRoot] > 0 || m.activeGitWrite[trimmedRoot] != "" || m.activeSyncGitWrite[trimmedRoot] > 0 {
			m.mu.Unlock()
			return nil, nil, nil, fmt.Errorf("cannot %s devcontainer for %q while synchronous, background, or lifecycle tasks are running", act, project)
		}
		for _, t := range m.tasks {
			t.mu.Lock()
			busy := t.info.Status == BGStatusRunning && t.repoRoot == trimmedRoot
			t.mu.Unlock()
			if busy {
				m.mu.Unlock()
				return nil, nil, nil, fmt.Errorf("cannot %s devcontainer for %q while synchronous, background, or lifecycle tasks are running", act, project)
			}
		}
	}
	active := 0
	for _, t := range m.tasks {
		t.mu.Lock()
		if t.info.Status == BGStatusRunning {
			active++
		}
		t.mu.Unlock()
	}
	if m.limits.MaxBGTasks > 0 && active+m.pendingBG >= m.limits.MaxBGTasks {
		m.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("maximum concurrent background tasks (%d) reached", m.limits.MaxBGTasks)
	}
	m.pendingBG++
	if trimmedRoot != "" {
		if m.pendingBGRoots == nil {
			m.pendingBGRoots = make(map[string]int)
		}
		m.pendingBGRoots[trimmedRoot]++
		if m.activeLifecycle == nil {
			m.activeLifecycle = make(map[string]int)
		}
		m.activeLifecycle[trimmedRoot]++
	}
	m.pendingBGWG.Add(1)
	m.mu.Unlock()

	var pendingWGDone sync.Once
	finishPendingWG := func() { pendingWGDone.Do(func() { m.pendingBGWG.Done() }) }

	var lifecycleOnce sync.Once
	releaseLifecycle = func() {
		lifecycleOnce.Do(func() {
			if trimmedRoot == "" {
				return
			}
			m.mu.Lock()
			m.activeLifecycle[trimmedRoot]--
			if m.activeLifecycle[trimmedRoot] <= 0 {
				delete(m.activeLifecycle, trimmedRoot)
			}
			m.mu.Unlock()
		})
	}

	settled := false
	releaseLocked := func() {
		if !settled {
			m.pendingBG--
			if trimmedRoot != "" {
				m.pendingBGRoots[trimmedRoot]--
				if m.pendingBGRoots[trimmedRoot] <= 0 {
					delete(m.pendingBGRoots, trimmedRoot)
				}
			}
			settled = true
		}
	}
	release = func() {
		m.mu.Lock()
		wasUnsettled := !settled
		releaseLocked()
		m.mu.Unlock()
		if wasUnsettled {
			releaseLifecycle()
		}
		finishPendingWG()
	}
	commit = func(id string, bt *bgTask) error {
		m.mu.Lock()
		releaseLocked()
		if m.shuttingDown {
			m.mu.Unlock()
			abortUnregisteredBGTask(bt)
			releaseLifecycle()
			finishPendingWG()
			return errors.New("task manager is shutting down")
		}
		bt.trackedInBGWG = true
		m.bgWG.Add(1)
		m.tasks[id] = bt
		m.pruneFinishedLocked()
		m.mu.Unlock()
		finishPendingWG()
		return nil
	}
	return commit, release, releaseLifecycle, nil
}

func abortUnregisteredBGTask(bt *bgTask) {
	if bt == nil {
		return
	}
	//Why: Pin the leader PID before killing/reaping and always fire bt.onReaped()
	// immediately after cmd.Wait() (strictly before bt.onComplete) so downstream
	// policy hooks (e.g. enforceRolePolicy -> prepCmd.Cancel) see ReapGuard marked
	// reaped and can never send raw -pid signals to a recycled PGID.
	var pin *procutil.ProcessGroupPin
	if bt.cmd != nil {
		pin = procutil.PinProcessGroup(bt.cmd)
		defer pin.Close()
	}
	if bt.cancel != nil {
		bt.cancel()
	}
	if bt.cmd != nil {
		//Why: Fall back to bt.cmd.Process.Kill() if strict -pgid signaling fails
		// (e.g. escaped PGID or EPERM on group) so bt.cmd.Wait() cannot hang Shutdown.
		procutil.KillProcessGroupOrProcess(bt.cmd, syscall.SIGKILL)
	}
	if bt.info.RuntimeMode == runtime.ModeDirect && bt.execID != "" {
		procutil.KillTaggedProcesses(taskRunIDEnv, bt.execID, syscall.SIGKILL)
	}
	if bt.customCancel != nil {
		bt.customCancel()
	}
	//Why: Honor the ExternalBGSpec.BeforeReap contract strictly before cmd.Wait()
	// so external guards (e.g. PreparedCommand) suppress raw -pid signaling before reaping.
	if bt.beforeReap != nil {
		bt.beforeReap()
	}
	if bt.cmd != nil && bt.cmd.Process != nil {
		_ = bt.cmd.Wait()
	}
	if bt.info.RuntimeMode == runtime.ModeDirect && bt.execID != "" {
		procutil.KillTaggedProcesses(taskRunIDEnv, bt.execID, syscall.SIGKILL)
	}
	bt.mu.Lock()
	bt.reaped = true
	bt.mu.Unlock()
	if bt.onReaped != nil {
		bt.onReaped()
	}
	if bt.logFile != nil {
		_ = bt.logFile.Close()
	}
	if bt.info.LogPath != "" {
		_ = security.RemoveTaskLogNoFollow(bt.info.LogPath)
	}
	if bt.tempDir != "" {
		_ = os.RemoveAll(bt.tempDir)
	}
	if bt.onComplete != nil {
		bt.onComplete(BGStatusKilled)
	}
}

func (m *Manager) composeBGRedactor(callerRedact func([]byte) []byte, callerMaxLen int) (func([]byte) []byte, int) {
	creds := m.controlCredentials()
	maxLen := callerMaxLen
	hasOutputRedact := false
	if m.output != nil {
		if outLen := m.output.MaxRedactValueLen(); outLen > 0 {
			hasOutputRedact = true
			if outLen > maxLen {
				maxLen = outLen
			}
		}
	}
	hasCredsRedact := false
	if creds != nil {
		if credsLen := creds.RedactMaxLen(); credsLen > 0 {
			hasCredsRedact = true
			if credsLen > maxLen {
				maxLen = credsLen
			}
		}
	}
	if callerRedact == nil && !hasOutputRedact && !hasCredsRedact {
		return nil, 0
	}
	//Why: Compose caller-supplied redactors (e.g., subagent API key / bridge token) with
	// Manager's OutputProcessor and ControlCredentials whenever any value-level secret is
	// configured, so external background tasks never bypass global redaction while zero-secret
	// tasks avoid unnecessary streaming overlap buffering.
	return func(b []byte) []byte {
		if callerRedact != nil {
			b = callerRedact(b)
		}
		if hasCredsRedact {
			b = creds.RedactSecrets(b)
		}
		if hasOutputRedact {
			b = m.output.RedactSecrets(b)
		}
		return b
	}, maxLen
}

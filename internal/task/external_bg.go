package task

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

type externalBGTaskIDContextKey struct{}

// ExternalBGTaskIDFromContext returns the task ID assigned by StartExternalBG
// to its Prepare callback context, or "" if ctx is not an external BG task context.
func ExternalBGTaskIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(externalBGTaskIDContextKey{}).(string)
	return id
}

// ExternalBGOptions registers an externally prepared *exec.Cmd (such as an async subagent
// review_code or dispatch_subagent run) with Manager's background task tracker so callers
// can inspect it via poll_bg/wait_bg/kill_bg/list_bg and receive completion notifications.
type ExternalBGOptions struct {
	IDPrefix                  string
	Kind                      BGTaskKind
	Project                   string
	RepoRoot                  string
	WorkDir                   string
	CommandLabel              string
	RuntimeMode               runtime.Mode
	Timeout                   time.Duration
	AllowDuringScopedDispatch bool
	// Prepare builds the command and optional customCancel hook.
	// Contract: if cmd was created with exec.CommandContext and the caller wants
	// child-context cancellation bridged to customCancel via os/exec's cmd.Cancel,
	// Prepare must return cmd with a non-nil cmd.Cancel (default from CommandContext,
	// or re-installed if Prepare itself calls ConfigureManagedProcessGroup).
	Prepare       func(taskCtx context.Context) (*exec.Cmd, func(), error)
	Redact        func([]byte) []byte
	RedactMaxLen  int
	FormatSummary func([]byte) string
	BeforeReap    func() // optional: invoked before cmd.Wait() in unpinned paths before kernel reap
	OnReaped      func()
	OnComplete    func(BGStatus)
}

type redactingWriter struct {
	dst     io.Writer
	redact  func([]byte) []byte
	maxLen  int
	mu      sync.Mutex
	pending []byte
}

func newRedactingWriter(dst io.Writer, redact func([]byte) []byte, maxLen int) *redactingWriter {
	return &redactingWriter{dst: dst, redact: redact, maxLen: maxLen}
}

func (w *redactingWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	redactor := &streamRedactor{
		redact:  w.redact,
		maxLen:  w.maxLen,
		pending: w.pending,
	}
	if redactor.redact == nil {
		redactor.redact = func(b []byte) []byte { return b }
	}
	if redactor.maxLen <= 0 {
		redactor.maxLen = defaultRedactOverlapBytes
	}
	var writeErr error
	redactor.write(p, func(out []byte) {
		if writeErr != nil || len(out) == 0 {
			return
		}
		if _, err := w.dst.Write(out); err != nil {
			writeErr = err
		}
	})
	w.pending = redactor.pending
	if writeErr != nil {
		return 0, writeErr
	}
	return len(p), nil
}

func (w *redactingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.redact == nil && len(w.pending) == 0 {
		return nil
	}
	redactor := &streamRedactor{
		redact:  w.redact,
		maxLen:  w.maxLen,
		pending: w.pending,
	}
	if redactor.redact == nil {
		redactor.redact = func(b []byte) []byte { return b }
	}
	if redactor.maxLen <= 0 {
		redactor.maxLen = defaultRedactOverlapBytes
	}
	var writeErr error
	redactor.flush(func(out []byte) {
		if writeErr != nil || len(out) == 0 {
			return
		}
		if _, err := w.dst.Write(out); err != nil {
			writeErr = err
		}
	})
	w.pending = nil
	return writeErr
}

// PrepareGitCommand implements subagent.GitCommandHelper using control-plane credentials.
func (m *Manager) PrepareGitCommand(baseEnv []string, args []string) ([]string, []string) {
	if m == nil {
		return baseEnv, args
	}
	return m.controlCredentials().PrepareCommand("git", baseEnv, args)
}

// PrepareGitCommandForHost prepares a control-plane git command using per-host credentials.
func (m *Manager) PrepareGitCommandForHost(host string, baseEnv []string, args []string) ([]string, []string) {
	if m == nil {
		return baseEnv, args
	}
	return m.controlCredentials().PrepareCommandForHost("git", host, baseEnv, args)
}

// ValidateGitRemotesForProject validates that configured git remotes in workDir
// match the canonical project host/owner/repo and configured control-plane host policy.
// Why: Exposed for subagent review fetches so tampered .git/config remotes fail closed
// before git fetch/ls-remote can contact an unauthorized repository or host.
func (m *Manager) ValidateGitRemotesForProject(workDir, project string) error {
	if m == nil {
		return nil
	}
	return validateRepoRemotesMatchProject(workDir, project, m.controlCredentials())
}

// RedactControlSecrets implements subagent.GitCommandHelper using control-plane credentials.
func (m *Manager) RedactControlSecrets(raw []byte) []byte {
	if m == nil {
		return raw
	}
	return m.controlCredentials().RedactSecrets(raw)
}

// StartExternalBG starts an externally prepared command as a tracked background task.
func (m *Manager) StartExternalBG(opts ExternalBGOptions) (*BGTaskInfo, error) {
	if m == nil {
		return nil, errors.New("task manager is nil")
	}
	if opts.Prepare == nil {
		return nil, errors.New("external background task prepare callback is required")
	}

	prefix := strings.TrimSpace(opts.IDPrefix)
	if prefix == "" {
		prefix = "bg"
	}
	id := fmt.Sprintf("%s-%d", prefix, m.seq.Add(1))
	repoRoot := strings.TrimSpace(opts.RepoRoot)
	commitBG, releaseBG, err := m.reserveBGSlotWithID(id, repoRoot, func() error {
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
		if !opts.AllowDuringScopedDispatch && m.activeScopedDispatch[repoRoot] > 0 {
			return fmt.Errorf("cannot start background task for %q while a role-scoped subagent dispatch is active", projectLabel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer releaseBG()

	effTimeout := opts.Timeout
	if effTimeout <= 0 {
		effTimeout = m.limits.DefaultBGTimeout
	}
	if effTimeout <= 0 {
		effTimeout = 30 * time.Minute
	}
	if m.limits.MaxBGTimeout > 0 && effTimeout > m.limits.MaxBGTimeout {
		effTimeout = m.limits.MaxBGTimeout
	}

	taskCtx, cancel := context.WithTimeout(m.baseContext(), effTimeout)
	taskCtx = context.WithValue(taskCtx, externalBGTaskIDContextKey{}, id)

	cmd, customCancel, err := opts.Prepare(taskCtx)
	if err != nil {
		cancel()
		return nil, err
	}
	if customCancel != nil {
		//Why: Wrap customCancel in sync.Once so cancellation, kill, cleanupOnFailure,
		// abortUnregisteredBGTask, and post-exit quiesce paths can never invoke a caller's
		// cancel callback more than once even if it is not self-idempotent.
		rawCancel := customCancel
		var cancelOnce sync.Once
		customCancel = func() { cancelOnce.Do(rawCancel) }
	}

	var logFile *os.File
	var logPath string
	handedOff := false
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
			_ = os.Remove(logPath)
			logPath = ""
		}
		if opts.OnComplete != nil {
			opts.OnComplete(status)
		}
	}
	if logDir := m.output.LogDir(); logDir != "" {
		if mkErr := os.MkdirAll(logDir, 0o700); mkErr != nil {
			cleanupOnFailure(BGStatusFailed)
			return nil, fmt.Errorf("create task log dir: %w", mkErr)
		}
		logPath = filepath.Join(logDir, id+".log")
		f, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if openErr != nil {
			cleanupOnFailure(BGStatusFailed)
			return nil, fmt.Errorf("create background log file: %w", openErr)
		}
		logFile = f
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
	buf := newLockedBuffer(maxBGMemoryBytes, logFile)
	var writer io.Writer = buf
	var redacting *redactingWriter
	if opts.Redact != nil {
		redacting = newRedactingWriter(buf, opts.Redact, opts.RedactMaxLen)
		writer = redacting
	}
	cmd.Stdout = writer
	cmd.Stderr = writer

	//Why: Re-check shuttingDown immediately before cmd.Start() so shutdown races do not
	// launch new external subagent/review processes once Shutdown has started draining.
	if m.isShuttingDown() {
		cleanupOnFailure(BGStatusKilled)
		return nil, errors.New("task manager is shutting down")
	}
	if err := taskCtx.Err(); err != nil {
		cleanupOnFailure(BGStatusKilled)
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		cleanupOnFailure(BGStatusFailed)
		return nil, fmt.Errorf("start background command: %w", err)
	}

	rtMode := opts.RuntimeMode
	if rtMode == "" {
		rtMode = runtime.ModeDirect
	}

	slog.Debug("started external background task",
		"task_id", id,
		"project", opts.Project,
		"runtime_mode", rtMode,
		"work_dir", opts.WorkDir,
	)

	kind := opts.Kind
	if kind == "" {
		switch prefix {
		case "rev":
			kind = BGTaskKindReview
		case "sub":
			kind = BGTaskKindSubagent
		default:
			kind = BGTaskKindExternal
		}
	}
	bt := &bgTask{
		info: BGTaskInfo{
			ID:          id,
			Kind:        kind,
			Project:     opts.Project,
			WorkDir:     opts.WorkDir,
			Command:     opts.CommandLabel,
			Status:      BGStatusRunning,
			StartedAt:   time.Now(),
			LogPath:     logPath,
			RuntimeMode: rtMode,
		},
		repoRoot:      opts.RepoRoot,
		cmd:           cmd,
		cancel:        cancel,
		customCancel:  customCancel,
		formatSummary: opts.FormatSummary,
		buf:           buf,
		logFile:       logFile,
		doneCh:        make(chan struct{}),
		beforeReap:    opts.BeforeReap,
		onReaped:      opts.OnReaped,
		onComplete:    opts.OnComplete,
	}
	if redacting != nil {
		bt.flushFn = func() { _ = redacting.Flush() }
	}

	handedOff = true
	if err := commitBG(id, bt); err != nil {
		return nil, err
	}

	go m.watchBGTask(taskCtx, bt)

	snap := bt.snapshot()
	return &snap, nil
}

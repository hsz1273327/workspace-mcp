package task

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	maxSyncMemoryBytes          = 4 * 1024 * 1024 // 4 MiB in-memory cap for sync command output
	maxBGMemoryBytes            = 1024 * 1024     // 1 MiB sliding in-memory window per background task
	defaultWaitTimeout          = 25 * time.Second
	maxWaitTimeout              = 60 * time.Second
	defaultWaitProgressInterval = 5 * time.Second
	notifyTailBytes             = 4096
)

// Package-level process lifecycle hooks overridable in tests to exercise unpinned/fallback paths.
var (
	pinProcessGroupFn = procutil.PinProcessGroup
	waitBeforeReapFn  = procutil.WaitBeforeReap
)

// Limits bounds sync and background task execution, resource retention, and control-plane CLI policy.
type Limits struct {
	DefaultSyncTimeout     time.Duration
	MaxSyncTimeout         time.Duration
	MaxBGTasks             int
	MaxRetainedBGTasks     int
	BGTaskRetention        time.Duration
	DefaultBGTimeout       time.Duration
	MaxBGTimeout           time.Duration
	DefaultBGWaitTimeout   time.Duration
	MaxBGWaitTimeout       time.Duration
	BGWaitProgressInterval time.Duration
	TaskLogRetention       time.Duration
	ControlCLI             ControlCLIPolicy
	Sandbox                security.SandboxConfig
}

// SyncResult captures the outcome of a synchronous command execution.
type SyncResult struct {
	ExitCode    int          `json:"exit_code"`
	Output      string       `json:"output"`
	Truncated   bool         `json:"truncated"`
	LogPath     string       `json:"log_path,omitempty"`
	DurationMs  int64        `json:"duration_ms"`
	TimedOut    bool         `json:"timed_out"`
	RuntimeMode runtime.Mode `json:"runtime_mode"`
}

// BGStatus describes the lifecycle state of a background task.
type BGStatus string

const (
	BGStatusRunning   BGStatus = "running"
	BGStatusCompleted BGStatus = "completed"
	BGStatusFailed    BGStatus = "failed"
	BGStatusKilled    BGStatus = "killed"
	BGStatusTimedOut  BGStatus = "timed_out"
)

// BGTaskKind categorizes the origin of a background task so workflow evidence
// checks can distinguish real shell/test runs from clone/lifecycle/subagent jobs.
type BGTaskKind string

const (
	BGTaskKindShell        BGTaskKind = "shell"
	BGTaskKindClone        BGTaskKind = "clone"
	BGTaskKindDevContainer BGTaskKind = "devcontainer"
	BGTaskKindReview       BGTaskKind = "review"
	BGTaskKindSubagent     BGTaskKind = "subagent"
	BGTaskKindExternal     BGTaskKind = "external"
)

// BGTaskInfo is an immutable snapshot of a background task's metadata.
type BGTaskInfo struct {
	ID          string       `json:"id"`
	Kind        BGTaskKind   `json:"kind,omitempty"`
	Project     string       `json:"project,omitempty"`
	WorkDir     string       `json:"work_dir"`
	Command     string       `json:"command"`
	Status      BGStatus     `json:"status"`
	ExitCode    int          `json:"exit_code"`
	StartedAt   time.Time    `json:"started_at"`
	FinishedAt  *time.Time   `json:"finished_at,omitempty"`
	LogPath     string       `json:"log_path,omitempty"`
	SessionID   string       `json:"session_id,omitempty"`
	RuntimeMode runtime.Mode `json:"runtime_mode"`
}

// PollResult returns incremental output and updated state for a background task.
type PollResult struct {
	Task       BGTaskInfo `json:"task"`
	Output     string     `json:"output"`
	NextOffset int64      `json:"next_offset"`
	Truncated  bool       `json:"truncated"`
}

// Manager coordinates synchronous and process-group-backed background command execution.
type Manager struct {
	guard             *security.PathGuard
	router            *runtime.Router
	output            *security.OutputProcessor
	limits            Limits
	controlPolicy     *compiledControlCLIPolicy
	credentials       *ControlCredentials
	allowedCloneHosts []string

	mu                    sync.Mutex
	tasks                 map[string]*bgTask
	activeSync            map[string]int
	activeSyncLogs        map[string]struct{}
	activeLifecycle       map[string]int
	activeScopedDispatch  map[string]int
	activeReviewWorktrees map[string]int
	repoWriteLocks        map[string]chan struct{}
	verifiedEvidence      map[string]verifiedEvidenceEntry
	pendingBG             int
	pendingBGRoots        map[string]int
	pendingBGTaskRoots    map[string]string
	syncCancels           map[uint64]context.CancelFunc
	notifier              notify.Notifier
	shuttingDown          bool
	shutdownCtx           context.Context
	shutdownCancel        context.CancelFunc
	syncWG                sync.WaitGroup
	pendingBGWG           sync.WaitGroup
	bgWG                  sync.WaitGroup
	notifyWG              sync.WaitGroup
	seq                   atomic.Uint64
	cleanupExecHook       func(repoRoot, execID string)
}

type bgTask struct {
	info          BGTaskInfo
	repoRoot      string
	execID        string
	cmd           *exec.Cmd
	cancel        context.CancelFunc
	buf           *lockedBuffer
	logFile       *os.File
	tempDir       string
	doneCh        chan struct{}
	customCancel  func()
	formatSummary func([]byte) string
	beforeReap    func()
	onReaped      func()
	onComplete    func(BGStatus)
	flushFn       func()
	mu            sync.Mutex
	pgPin         *procutil.ProcessGroupPin
	killRequested bool
	leaderExited  bool
	reaped        bool
	trackedInBGWG bool
}

// lockedBuffer is a thread-safe bounded sliding-window buffer that optionally tees
// all output to a persistent log file so long-running tasks cannot OOM the server.
const defaultRedactOverlapBytes = 256

// streamRedactor performs overlap-aware redaction across arbitrary Write chunk
// boundaries by retaining a tail of maxLen-1 bytes until more output arrives or Flush is called.
type streamRedactor struct {
	redact  func([]byte) []byte
	maxLen  int
	pending []byte
}

func newStreamRedactor(redact func([]byte) []byte, maxLen int) *streamRedactor {
	if redact == nil {
		return nil
	}
	if maxLen <= 0 {
		maxLen = defaultRedactOverlapBytes
	}
	return &streamRedactor{redact: redact, maxLen: maxLen}
}

func (r *streamRedactor) write(p []byte, emit func([]byte)) {
	if r == nil {
		if len(p) > 0 {
			emit(p)
		}
		return
	}
	if len(p) > 0 {
		r.pending = append(r.pending, p...)
	}
	r.drain(emit, false)
}

func (r *streamRedactor) flush(emit func([]byte)) {
	if r == nil {
		return
	}
	r.drain(emit, true)
}

func (r *streamRedactor) drain(emit func([]byte), final bool) {
	if len(r.pending) == 0 {
		return
	}
	redacted := r.redact(r.pending)
	if final || r.maxLen <= 1 {
		if len(redacted) > 0 {
			emit(redacted)
		}
		r.pending = nil
		return
	}
	keep := r.maxLen - 1
	if len(redacted) <= keep {
		r.pending = append(r.pending[:0], redacted...)
		return
	}
	emitLen := len(redacted) - keep
	tail := append([]byte(nil), redacted[emitLen:]...)
	if emitLen > 0 {
		emit(redacted[:emitLen])
	}
	r.pending = tail
}

type lockedBuffer struct {
	mu          sync.Mutex
	data        []byte
	baseOffset  int64
	maxBytes    int
	logFile     *os.File
	ownsLogFile bool
	spilledPath string
	onSpill     func() (*os.File, string, error)
	redactor    *streamRedactor
}

func newLockedBuffer(maxBytes int, logFile *os.File) *lockedBuffer {
	return &lockedBuffer{
		maxBytes: maxBytes,
		logFile:  logFile,
	}
}

func newLockedBufferWithRedactor(maxBytes int, logFile *os.File, redact func([]byte) []byte, maxSecretLen ...int) *lockedBuffer {
	buf := &lockedBuffer{
		maxBytes: maxBytes,
		logFile:  logFile,
	}
	if redact != nil {
		if len(maxSecretLen) == 0 {
			buf.redactor = newStreamRedactor(redact, defaultRedactOverlapBytes)
		} else if maxSecretLen[0] > 0 {
			buf.redactor = newStreamRedactor(redact, maxSecretLen[0])
		}
	}
	return buf
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.redactor != nil {
		b.redactor.write(p, b.appendLocked)
		return origLen, nil
	}
	b.appendLocked(p)
	return origLen, nil
}

func (b *lockedBuffer) Flush() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.redactor != nil {
		b.redactor.flush(b.appendLocked)
	}
}

// Close flushes any pending redaction tail and closes any internally spilled logFile.
// Externally provided logFiles remain the caller's responsibility.
func (b *lockedBuffer) Close() error {
	b.Flush()
	b.mu.Lock()
	var closeErr error
	if b.ownsLogFile && b.logFile != nil {
		closeErr = b.logFile.Close()
		b.logFile = nil
		b.ownsLogFile = false
	}
	b.mu.Unlock()
	return closeErr
}

func (b *lockedBuffer) SpilledPath() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spilledPath
}

func (b *lockedBuffer) appendLocked(p []byte) {
	if len(p) == 0 {
		return
	}
	if b.logFile == nil && b.onSpill != nil && b.maxBytes > 0 && len(b.data)+len(p) > b.maxBytes {
		spillFn := b.onSpill
		b.onSpill = nil
		if f, path, err := spillFn(); err == nil && f != nil {
			b.logFile = f
			b.ownsLogFile = true
			b.spilledPath = path
			if len(b.data) > 0 {
				_, _ = b.logFile.Write(b.data)
			}
		}
	}
	if b.logFile != nil {
		_, _ = b.logFile.Write(p)
	}
	if b.maxBytes <= 0 {
		b.data = append(b.data, p...)
		return
	}
	if len(p) >= b.maxBytes {
		b.baseOffset += int64(len(b.data)) + int64(len(p)-b.maxBytes)
		b.data = append(b.data[:0], p[len(p)-b.maxBytes:]...)
		return
	}
	b.data = append(b.data, p...)
	if len(b.data) > b.maxBytes {
		excess := len(b.data) - b.maxBytes
		b.baseOffset += int64(excess)
		copy(b.data, b.data[excess:])
		b.data = b.data[:b.maxBytes]
	}
}

func (b *lockedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.baseOffset > 0
}

func (b *lockedBuffer) TotalLen() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.baseOffset + int64(len(b.data))
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, len(b.data))
	copy(out, b.data)
	return out
}

func (b *lockedBuffer) Tail(maxBytes int) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if maxBytes <= 0 || len(b.data) <= maxBytes {
		out := make([]byte, len(b.data))
		copy(out, b.data)
		return out
	}
	tail := b.data[len(b.data)-maxBytes:]
	out := make([]byte, len(tail))
	copy(out, tail)
	return out
}

func (b *lockedBuffer) Slice(offset int64, maxBytes int) ([]byte, int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := b.baseOffset + int64(len(b.data))
	truncated := false
	if offset < b.baseOffset {
		offset = b.baseOffset
		truncated = true
	}
	if offset >= total {
		return nil, total, truncated
	}
	rel := int(offset - b.baseOffset)
	avail := b.data[rel:]
	if maxBytes > 0 && len(avail) > maxBytes {
		avail = avail[:maxBytes]
		truncated = true
	}
	cp := make([]byte, len(avail))
	copy(cp, avail)
	return cp, offset + int64(len(cp)), truncated
}

// NewManager creates a task Manager.
func NewManager(guard *security.PathGuard, router *runtime.Router, output *security.OutputProcessor, limits Limits) *Manager {
	if limits.DefaultSyncTimeout <= 0 {
		limits.DefaultSyncTimeout = 30 * time.Second
	}
	if limits.MaxSyncTimeout <= 0 {
		limits.MaxSyncTimeout = 5 * time.Minute
	}
	if limits.MaxBGTasks <= 0 {
		limits.MaxBGTasks = 8
	}
	if limits.MaxRetainedBGTasks <= 0 {
		limits.MaxRetainedBGTasks = 32
	}
	if limits.DefaultBGTimeout <= 0 {
		limits.DefaultBGTimeout = 30 * time.Minute
	}
	if limits.MaxBGTimeout <= 0 {
		limits.MaxBGTimeout = 4 * time.Hour
	}
	if limits.DefaultBGWaitTimeout <= 0 {
		limits.DefaultBGWaitTimeout = defaultWaitTimeout
	}
	if limits.MaxBGWaitTimeout <= 0 {
		limits.MaxBGWaitTimeout = maxWaitTimeout
	}
	if limits.DefaultBGWaitTimeout > limits.MaxBGWaitTimeout {
		limits.DefaultBGWaitTimeout = limits.MaxBGWaitTimeout
	}
	if limits.BGWaitProgressInterval <= 0 {
		limits.BGWaitProgressInterval = defaultWaitProgressInterval
	}
	if output == nil {
		output = security.NewOutputProcessor("", 32768, nil)
	}
	if router != nil {
		router.SetEnvFilterIfUnset(output.FilterEnv)
	}
	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	return &Manager{
		guard:                 guard,
		router:                router,
		output:                output,
		limits:                limits,
		controlPolicy:         compileControlCLIPolicy(limits.ControlCLI),
		tasks:                 make(map[string]*bgTask),
		activeSync:            make(map[string]int),
		activeSyncLogs:        make(map[string]struct{}),
		activeLifecycle:       make(map[string]int),
		activeScopedDispatch:  make(map[string]int),
		activeReviewWorktrees: make(map[string]int),
		verifiedEvidence:      make(map[string]verifiedEvidenceEntry),
		pendingBGRoots:        make(map[string]int),
		pendingBGTaskRoots:    make(map[string]string),
		syncCancels:           make(map[uint64]context.CancelFunc),
		shutdownCtx:           shutdownCtx,
		shutdownCancel:        shutdownCancel,
	}
}

// baseContext returns the manager-scoped context that is canceled as soon as shutdown begins.
func (m *Manager) baseContext() context.Context {
	m.mu.Lock()
	ctx := m.shutdownCtx
	m.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func (m *Manager) isShuttingDown() bool {
	m.mu.Lock()
	sd := m.shuttingDown
	m.mu.Unlock()
	return sd
}

// CancelActiveRuns transitions Manager into shutting-down state and cancels in-flight
// synchronous commands and pending background task Prepare contexts without waiting
// for process drain or removing credential files.
func (m *Manager) CancelActiveRuns() {
	m.mu.Lock()
	m.shuttingDown = true
	//Why: Mark running background tasks as killRequested before canceling shutdownCtx so
	// watchBGTask classifies shutdown-driven termination as BGStatusKilled rather than BGStatusFailed.
	for _, bt := range m.tasks {
		bt.mu.Lock()
		if bt.info.Status == BGStatusRunning {
			bt.killRequested = true
		}
		bt.mu.Unlock()
	}
	shutdownCancel := m.shutdownCancel
	syncCancels := make([]context.CancelFunc, 0, len(m.syncCancels))
	for id, cancelFn := range m.syncCancels {
		syncCancels = append(syncCancels, cancelFn)
		delete(m.syncCancels, id)
	}
	m.mu.Unlock()
	if shutdownCancel != nil {
		shutdownCancel()
	}
	for _, cancelFn := range syncCancels {
		cancelFn()
	}
}

// SetNotifier attaches an optional asynchronous completion notifier for background tasks.
func (m *Manager) SetNotifier(n notify.Notifier) {
	m.mu.Lock()
	m.notifier = n
	m.mu.Unlock()
}

// SetCredentials attaches optional instance-level startup credentials for control-plane
// git, gh, and tea invocations. Credentials are never exposed to run_bash, run_python,
// start_bg, or DevContainer processes.
func (m *Manager) SetCredentials(c *ControlCredentials) {
	m.mu.Lock()
	m.credentials = c
	allowedCloneHosts := append([]string(nil), m.allowedCloneHosts...)
	output := m.output
	m.mu.Unlock()
	if c != nil {
		c.AddAllowedHosts(allowedCloneHosts...)
		if output != nil {
			output.AddRedactValues(c.SecretValues()...)
		}
	}
}

// SetAllowedCloneHosts registers additional hosts permitted for outbound clone_repo calls
// and trusted for global Git credential scoping.
func (m *Manager) SetAllowedCloneHosts(hosts ...string) {
	m.mu.Lock()
	m.allowedCloneHosts = append([]string(nil), hosts...)
	c := m.credentials
	m.mu.Unlock()
	if c != nil {
		c.AddAllowedHosts(hosts...)
	}
}

func (m *Manager) controlCredentials() *ControlCredentials {
	m.mu.Lock()
	c := m.credentials
	m.mu.Unlock()
	return c
}

func (m *Manager) snapshotAllowedCloneHosts() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.allowedCloneHosts) == 0 {
		return nil
	}
	return append([]string(nil), m.allowedCloneHosts...)
}

// NotifyMissingTool dispatches an asynchronous failure alert to the configured notifier
// (if any) when a required host CLI tool is missing during tool execution.
func (m *Manager) NotifyMissingTool(toolName, workDir, missingCmd string, err error) {
	if err == nil {
		return
	}
	now := time.Now()
	project := ""
	if resolved, rErr := m.guard.Resolve(workDir); rErr == nil {
		project = m.guard.ProjectID(resolved)
	}
	m.dispatchNotification(notify.TaskCompletionEvent{
		TaskID:     fmt.Sprintf("tool-%d", m.seq.Add(1)),
		Project:    project,
		WorkDir:    workDir,
		Command:    fmt.Sprintf("%s (%s)", toolName, missingCmd),
		Status:     string(BGStatusFailed),
		ExitCode:   127,
		StartedAt:  now,
		FinishedAt: now,
		OutputTail: err.Error(),
	})
}

func (m *Manager) dispatchNotification(event notify.TaskCompletionEvent) {
	m.mu.Lock()
	notifier := m.notifier
	if notifier == nil || m.shuttingDown {
		m.mu.Unlock()
		return
	}
	m.notifyWG.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.notifyWG.Done()
		if err := notifier.NotifyTaskCompleted(context.Background(), event); err != nil {
			slog.Warn("failed to deliver task notification", "task_id", event.TaskID, "error", err)
		}
	}()
}

// ActiveRepoRoots returns the set of canonical repository root paths that currently have
// at least one running synchronous command, reserved-but-uncommitted background task, or
// running background task.
func (m *Manager) ActiveRepoRoots() map[string]struct{} {
	active := make(map[string]struct{})
	m.mu.Lock()
	for repoRoot, count := range m.activeSync {
		if count > 0 {
			active[repoRoot] = struct{}{}
		}
	}
	for repoRoot, count := range m.activeLifecycle {
		if count > 0 {
			active[repoRoot] = struct{}{}
		}
	}
	for repoRoot, count := range m.activeScopedDispatch {
		if count > 0 {
			active[repoRoot] = struct{}{}
		}
	}
	for repoRoot, count := range m.pendingBGRoots {
		if count > 0 {
			active[repoRoot] = struct{}{}
		}
	}
	for _, bt := range m.tasks {
		bt.mu.Lock()
		if bt.info.Status == BGStatusRunning && bt.repoRoot != "" {
			active[bt.repoRoot] = struct{}{}
		}
		bt.mu.Unlock()
	}
	m.mu.Unlock()
	return active
}

// reserveSyncSlot atomically reserves an in-flight synchronous task slot for repoRoot
// after checking that no synchronous or background task is already active on it. This
// closes the TOCTOU window between ActiveRepoRoots() and devcontainer_control execution.
func (m *Manager) reserveSyncSlot(repoRoot string) (release func(), busy bool, err error) {
	key := strings.TrimSpace(repoRoot)
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, false, errors.New("task manager is shutting down")
	}
	if key != "" {
		if m.activeLifecycle[key] > 0 || m.activeSync[key] > 0 || m.activeScopedDispatch[key] > 0 || m.pendingBGRoots[key] > 0 {
			m.mu.Unlock()
			return nil, true, nil
		}
		for _, bt := range m.tasks {
			bt.mu.Lock()
			running := bt.info.Status == BGStatusRunning && bt.repoRoot == key
			bt.mu.Unlock()
			if running {
				m.mu.Unlock()
				return nil, true, nil
			}
		}
	}
	if m.activeSync == nil {
		m.activeSync = make(map[string]int)
	}
	if m.activeLifecycle == nil {
		m.activeLifecycle = make(map[string]int)
	}
	if key != "" {
		m.activeSync[key]++
		m.activeLifecycle[key]++
	}
	m.syncWG.Add(1)
	m.mu.Unlock()

	var once sync.Once
	release = func() {
		once.Do(func() {
			defer m.syncWG.Done()
			if key != "" {
				m.mu.Lock()
				m.activeSync[key]--
				if m.activeSync[key] <= 0 {
					delete(m.activeSync, key)
				}
				m.activeLifecycle[key]--
				if m.activeLifecycle[key] <= 0 {
					delete(m.activeLifecycle, key)
				}
				m.mu.Unlock()
			}
		})
	}
	return release, false, nil
}

func (m *Manager) beginSyncActivity(repoRoot string) (func(), error) {
	return m.beginSyncActivityWithOptions(repoRoot, false)
}

func (m *Manager) repoWriteLock(repoRoot string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.repoWriteLocks == nil {
		m.repoWriteLocks = make(map[string]chan struct{})
	}
	lock := m.repoWriteLocks[repoRoot]
	if lock == nil {
		lock = make(chan struct{}, 1)
		m.repoWriteLocks[repoRoot] = lock
	}
	return lock
}

// BeginRepoWriteActivity atomically checks that no DevContainer lifecycle mutation
// or role-scoped subagent dispatch is active for the repository containing rawPath,
// and holds a synchronous activity slot until the returned release callback is invoked.
func (m *Manager) BeginRepoWriteActivity(rawPath string) (func(), error) {
	return m.BeginRepoWriteActivityContext(context.Background(), rawPath)
}

// BeginRepoWriteActivityContext is the context-aware variant of BeginRepoWriteActivity.
//Why: Using a channel-based per-repo semaphore lets HTTP/MCP writers (apply_patch,
// shared_assets import) abort promptly when ctx is canceled or times out instead of
// hanging indefinitely behind another slow operation.
func (m *Manager) BeginRepoWriteActivityContext(ctx context.Context, rawPath string) (func(), error) {
	if m == nil || m.guard == nil {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	//Why: Fail closed on path resolution or missing project ID instead of silently returning
	// a no-op lock, so repo writers (apply_patch, shared_assets import) can never bypass
	// per-repo serialization or scoped-dispatch mutual exclusion.
	resolved, err := m.guard.Resolve(rawPath)
	if err != nil {
		return nil, fmt.Errorf("begin repo write activity: resolve %q: %w", rawPath, err)
	}
	proj := m.guard.ProjectID(resolved)
	if proj == "" {
		return nil, fmt.Errorf("begin repo write activity: path %q is not inside a repository project", rawPath)
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	//Why: Serialize concurrent repo writers (apply_patch, shared_assets import) per
	// repository so overlapping stage/commit/rollback cycles cannot clobber each other.
	sem := m.repoWriteLock(repoRoot)
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("begin repo write activity for %q: %w", proj, ctx.Err())
	}
	releaseSync, err := m.beginSyncActivity(repoRoot)
	if err != nil {
		<-sem
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			releaseSync()
			<-sem
		})
	}, nil
}

// BeginRepoReadActivity registers a non-exclusive synchronous activity slot for the
// repository containing rawPath without holding the per-repo exclusive write mutex.
//Why: Long-running read-only code reviews (up to 30m) must still block conflicting
// scoped dispatches and DevContainer lifecycle mutations via activeSync, without
// blocking unrelated concurrent repo writers (apply_patch, shared_assets import).
func (m *Manager) BeginRepoReadActivity(rawPath string) (func(), error) {
	if m == nil || m.guard == nil {
		return func() {}, nil
	}
	resolved, err := m.guard.Resolve(rawPath)
	if err != nil {
		return nil, fmt.Errorf("begin repo read activity: resolve %q: %w", rawPath, err)
	}
	proj := m.guard.ProjectID(resolved)
	if proj == "" {
		return nil, fmt.Errorf("begin repo read activity: path %q is not inside a repository project", rawPath)
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	releaseSync, err := m.beginSyncActivity(repoRoot)
	if err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(releaseSync)
	}, nil
}

// waitForCommandContext waits for cmd.Wait() while honoring ctx cancellation without
// racing killProcessGroup(cmd) against a leader PID that cmd.Wait() has already reaped.
//Why: Callers configure cmd with ConfigureManagedProcessGroup (cmd.Cancel = nil)
// so procutil.WaitWithContext owns cancellation exclusively and tears down the full
// process group (-pid) under ReapGuard without racing os/exec's watchCtx goroutine.
func waitForCommandContext(ctx context.Context, cmd *exec.Cmd, onCancel func()) (error, bool) {
	return procutil.WaitWithContext(ctx, cmd, nil, onCancel)
}

// BeginScopedDispatch acquires exclusive write-scope coordination for repoRoot so
// concurrent mutations (apply_patch, run_bash, start_bg, or another scoped dispatch)
// cannot race with role-policy workspace snapshots and rollbacks.
func (m *Manager) BeginScopedDispatch(repoRoot string) (func(), error) {
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errors.New("task manager is shutting down")
	}
	if repoRoot != "" {
		if m.activeLifecycle[repoRoot] > 0 {
			m.mu.Unlock()
			return nil, fmt.Errorf("cannot start role-scoped dispatch while a Dev Container lifecycle operation is in progress for %q", repoRoot)
		}
		if m.activeScopedDispatch[repoRoot] > 0 {
			m.mu.Unlock()
			return nil, fmt.Errorf("another role-scoped subagent dispatch is already active for %q; wait for it to finish before starting another", repoRoot)
		}
		if m.activeSync[repoRoot] > 0 || m.pendingBGRoots[repoRoot] > 0 {
			m.mu.Unlock()
			return nil, fmt.Errorf("cannot start role-scoped dispatch while commands are actively running in %q", repoRoot)
		}
		for _, bt := range m.tasks {
			bt.mu.Lock()
			status := bt.info.Status
			repo := bt.repoRoot
			bt.mu.Unlock()
			if status == BGStatusRunning && repo == repoRoot {
				m.mu.Unlock()
				return nil, fmt.Errorf("cannot start role-scoped dispatch while background tasks are actively running in %q", repoRoot)
			}
		}
		if m.activeScopedDispatch == nil {
			m.activeScopedDispatch = make(map[string]int)
		}
		m.activeScopedDispatch[repoRoot]++
	}
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			if repoRoot == "" {
				return
			}
			m.mu.Lock()
			m.activeScopedDispatch[repoRoot]--
			if m.activeScopedDispatch[repoRoot] <= 0 {
				delete(m.activeScopedDispatch, repoRoot)
			}
			m.mu.Unlock()
		})
	}, nil
}

// IsScopedDispatchActive reports whether a role-scoped subagent dispatch is active for repoRoot.
func (m *Manager) IsScopedDispatchActive(repoRoot string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeScopedDispatch[repoRoot] > 0
}

func (m *Manager) beginSyncActivityWithOptions(repoRoot string, allowDuringScopedDispatch bool) (func(), error) {
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errors.New("task manager is shutting down")
	}
	if repoRoot != "" && m.activeLifecycle[repoRoot] > 0 {
		m.mu.Unlock()
		return nil, fmt.Errorf("cannot execute command while a Dev Container lifecycle operation is in progress for %q", repoRoot)
	}
	if !allowDuringScopedDispatch && repoRoot != "" && m.activeScopedDispatch[repoRoot] > 0 {
		m.mu.Unlock()
		return nil, fmt.Errorf("cannot execute command while a role-scoped subagent dispatch is active for %q", repoRoot)
	}
	if m.activeSync == nil {
		m.activeSync = make(map[string]int)
	}
	if repoRoot != "" {
		m.activeSync[repoRoot]++
	}
	m.syncWG.Add(1)
	m.mu.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			defer m.syncWG.Done()
			if repoRoot != "" {
				m.mu.Lock()
				m.activeSync[repoRoot]--
				if m.activeSync[repoRoot] <= 0 {
					delete(m.activeSync, repoRoot)
				}
				m.mu.Unlock()
				if m.router != nil {
					m.router.TouchDevContainerIfTracked(repoRoot)
				}
			}
		})
	}
	return release, nil
}

// registerSyncCancel registers an in-flight synchronous command's cancel function so
// Manager.Shutdown() can terminate running synchronous commands promptly.
func (m *Manager) registerSyncCancel(cancel context.CancelFunc) func() {
	if cancel == nil {
		return func() {}
	}
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		cancel()
		return func() {}
	}
	if m.syncCancels == nil {
		m.syncCancels = make(map[uint64]context.CancelFunc)
	}
	id := m.seq.Add(1)
	m.syncCancels[id] = cancel
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			delete(m.syncCancels, id)
			m.mu.Unlock()
		})
	}
}

// TouchActivity refreshes the idle timestamp of an already-tracked Dev Container when
// read-only workspace tools (read_file, search_code, git_status) access target.
func (m *Manager) TouchActivity(target string) {
	resolved, err := m.guard.Resolve(target)
	if err != nil {
		return
	}
	proj := m.guard.ProjectID(resolved)
	if proj == "" {
		return
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	if m.router != nil {
		m.router.TouchDevContainerIfTracked(repoRoot)
	}
}

// RunBash executes a shell script synchronously inside a <host>/<owner>/<repo> directory.
// Direct invocations of gh or tea are rejected so forge CLIs always run on the control plane
// via RunControlCLI.
func (m *Manager) RunBash(ctx context.Context, project, workDir, script string, timeout time.Duration) (*SyncResult, error) {
	if strings.TrimSpace(script) == "" {
		return nil, errors.New("script cannot be empty")
	}
	if forbidden, ok := detectForbiddenShellCLI(script); ok {
		return nil, formatForbiddenShellCLIError("run_bash", forbidden)
	}
	return m.runSyncWithOptions(ctx, project, workDir, "bash", []string{"-c", script}, timeout, false, false, false, "")
}

func (m *Manager) runBashFromBridge(ctx context.Context, project, workDir, script string, timeout time.Duration, exemptBGTaskID string) (*SyncResult, error) {
	if strings.TrimSpace(script) == "" {
		return nil, errors.New("script cannot be empty")
	}
	if forbidden, ok := detectForbiddenShellCLI(script); ok {
		return nil, formatForbiddenShellCLIError("run_bash", forbidden)
	}
	return m.runSyncWithOptions(ctx, project, workDir, "bash", []string{"-c", script}, timeout, false, true, true, exemptBGTaskID)
}

// RunPython executes a python3 script synchronously inside a <host>/<owner>/<repo> directory.
// It always executes directly on the control plane (outside DevContainer) so scripts work even
// when a project's DevContainer lacks python3 or fails to start.
func (m *Manager) RunPython(ctx context.Context, project, workDir, script string, timeout time.Duration) (*SyncResult, error) {
	if strings.TrimSpace(script) == "" {
		return nil, errors.New("script cannot be empty")
	}
	return m.runSync(ctx, project, workDir, "python3", []string{"-c", script}, timeout, true)
}

// execControlCLI executes a control-plane CLI ("git", "gh", or "tea") directly outside
// DevContainer on behalf of the strongly-typed git_workflow and forge_workflow engines.
//
// Why: All user-facing invocations must arrive via typed workflow actions rather than
// free-form argument arrays, so this unexported executor enforces .git/config safety,
// remote ownership, host-scoped credentials, and non-interactive env uniformly.
func (m *Manager) execControlCLI(ctx context.Context, project, resolvedDir, cli string, args []string, timeout time.Duration, checkRemotes bool, runCommitPolicy bool) (*SyncResult, error) {
	trimmedCLI := strings.TrimSpace(cli)
	switch trimmedCLI {
	case "git", "gh", "tea":
	default:
		return nil, fmt.Errorf("unsupported internal control-plane CLI %q", cli)
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))

	releaseSync, err := m.beginSyncActivity(repoRoot)
	if err != nil {
		return nil, err
	}
	defer releaseSync()

	effTimeout := clampTimeout(timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()
	unregisterCancel := m.registerSyncCancel(cancel)
	defer unregisterCancel()

	taskID := fmt.Sprintf("cli-%d", m.seq.Add(1))
	if err := security.ValidateRepoGitConfig(resolvedDir); err != nil {
		return nil, err
	}
	effectiveArgs := make([]string, 0, len(args)+20)
	if trimmedCLI == "git" {
		effectiveArgs = append(effectiveArgs, security.SafeGitArgs(security.IsReadOnlyGitSubcommand(args))...)
		effectiveArgs = append(effectiveArgs, "-c", "safe.directory="+resolvedDir)
		if repoRoot != resolvedDir {
			effectiveArgs = append(effectiveArgs, "-c", "safe.directory="+repoRoot)
		}
		effectiveArgs = append(effectiveArgs, security.InjectNoExtDiff(args)...)
	} else {
		effectiveArgs = append(effectiveArgs, args...)
	}

	slog.Debug("executing control-plane CLI",
		"task_id", taskID,
		"project", project,
		"runtime_mode", runtime.ModeDirect,
		"repo_root", repoRoot,
		"work_dir", resolvedDir,
		"cli", trimmedCLI,
	)

	creds := m.controlCredentials()
	cmdCreds := creds
	targetHost := extractHostFromProjectID(project)
	//Why: Validate configured .git/config remotes for all gh/tea calls and remote git calls
	// so a tampered origin URL can never redirect control-plane credentials to another repo.
	if checkRemotes || trimmedCLI == "gh" || trimmedCLI == "tea" {
		if err := validateRepoRemotesMatchProject(resolvedDir, project, creds); err != nil {
			return nil, err
		}
	}
	if trimmedCLI == "gh" && cmdCreds != nil && cmdCreds.ghConfigured && targetHost != "" {
		expectedGHHost := strings.TrimSpace(cmdCreds.ghHost)
		if expectedGHHost == "" {
			expectedGHHost = "github.com"
		}
		if !forgeHostMatches(targetHost, expectedGHHost) {
			return nil, fmt.Errorf("blocked gh operation for project %q: configured GitHub host is %q, not %q", project, expectedGHHost, targetHost)
		}
	}
	if trimmedCLI == "tea" && cmdCreds != nil && cmdCreds.teaConfigured && targetHost != "" {
		loginName, ok := cmdCreds.GiteaLoginNameForHost(targetHost)
		if !ok {
			return nil, fmt.Errorf("blocked tea operation for project %q: no configured Gitea login matches host %q", project, targetHost)
		}
		//Why: Explicitly pin --login to the project host's matching Gitea login so tea never
		// falls back to an unrelated default login on another Gitea server. In tea v0.16.x,
		// --login is a subcommand flag (not a global option), so it must follow the subcommand.
		effectiveArgs = insertTeaLoginFlag(effectiveArgs, loginName)
	}
	if trimmedCLI == "git" {
		//Why: Pass resolvedDir (not repoRoot) so credential host scoping inspects the exact
		// same gitdir/worktree/nested-repo config set validated by ValidateRepoGitConfig.
		resolvedHost, allowCreds := resolveGitCredentialHost(resolvedDir, project, args, creds)
		if !allowCreds {
			slog.Warn("suppressing control-plane git credentials due to untrusted or unparseable remote/pushurl host",
				"project", project,
				"repo_root", repoRoot,
				"work_dir", resolvedDir,
			)
			cmdCreds = nil
			targetHost = ""
		} else {
			targetHost = resolvedHost
		}
	}
	cmdEnv, finalArgs := m.output.FilterEnv(os.Environ()), effectiveArgs
	if cmdCreds != nil {
		cmdEnv, finalArgs = cmdCreds.PrepareCommandForHost(trimmedCLI, targetHost, cmdEnv, effectiveArgs)
	}
	switch trimmedCLI {
	case "git":
		cmdEnv = security.SetEnvPairs(cmdEnv, [][2]string{
			{"GIT_PAGER", "cat"},
			{"PAGER", "cat"},
			{"GIT_EDITOR", "false"},
			{"GIT_SEQUENCE_EDITOR", "false"},
			{"EDITOR", "false"},
			{"GIT_TERMINAL_PROMPT", "0"},
		})
		if runCommitPolicy {
			if err := m.evaluateGitCommitPolicy(execCtx, repoRoot, resolvedDir, project, args, cmdEnv); err != nil {
				return nil, err
			}
		}
	case "gh", "tea":
		//Why: Strip GH_REPO unconditionally (even when cmdCreds is nil) so ambient host env
		// cannot redirect gh commands away from the validated repository.
		cmdEnv = filterEnvKeys(cmdEnv, map[string]struct{}{"GH_REPO": {}}, "")
		ghEnv := append(security.SafeGitEnvPairs(),
			[2]string{"GH_PAGER", "cat"},
			[2]string{"GH_EDITOR", "false"},
			[2]string{"GH_BROWSER", "false"},
			[2]string{"BROWSER", "false"},
		)
		cmdEnv = security.SetEnvPairs(cmdEnv, ghEnv)
	}
	cmd := exec.CommandContext(execCtx, trimmedCLI, finalArgs...)
	cmd.Dir = resolvedDir
	cmd.Env = cmdEnv

	procutil.ConfigureManagedProcessGroup(cmd)
	buf := m.newSyncOutputBuffer(taskID, creds)
	cmd.Stdout = buf
	cmd.Stderr = buf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			missing := missingToolName(err, trimmedCLI)
			missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, err)
			toolName := "forge_workflow"
			if trimmedCLI == "git" {
				toolName = "git_workflow"
			}
			m.NotifyMissingTool(toolName, resolvedDir, missing, missingErr)
			return nil, missingErr
		}
		return nil, fmt.Errorf("start control-plane CLI %q: %w", trimmedCLI, err)
	}

	waitErr, timedOut := waitForCommandContext(execCtx, cmd, nil)

	duration := time.Since(start)
	exitCode := procutil.ExtractExitCode(cmd, waitErr)
	inline, truncated, logPath, procErr := m.finalizeSyncOutput(taskID, buf)
	if procErr != nil {
		return nil, procErr
	}

	if exitCode == 127 && !timedOut {
		now := time.Now()
		m.dispatchNotification(notify.TaskCompletionEvent{
			TaskID:     taskID,
			Project:    project,
			WorkDir:    resolvedDir,
			Command:    trimmedCLI,
			Status:     string(BGStatusFailed),
			ExitCode:   exitCode,
			StartedAt:  start,
			FinishedAt: now,
			LogPath:    logPath,
			OutputTail: inline,
		})
	}

	slog.Debug("control-plane CLI finished",
		"task_id", taskID,
		"project", project,
		"runtime_mode", runtime.ModeDirect,
		"cli", trimmedCLI,
		"exit_code", exitCode,
		"timed_out", timedOut,
		"duration_ms", duration.Milliseconds(),
	)

	return &SyncResult{
		ExitCode:    exitCode,
		Output:      inline,
		Truncated:   truncated,
		LogPath:     logPath,
		DurationMs:  duration.Milliseconds(),
		TimedOut:    timedOut,
		RuntimeMode: runtime.ModeDirect,
	}, nil
}

// resolveCanonicalProject derives the canonical <host>/<owner>/<repo> ID from resolvedDir,
// rejects non-repository directories, and ensures any explicit project argument matches it.
func (m *Manager) resolveCanonicalProject(project, workDir, resolvedDir string) (string, error) {
	derived := m.guard.ProjectID(resolvedDir)
	if derived == "" {
		return "", fmt.Errorf("work_dir %q must be inside a <host>/<owner>/<repo> repository", workDir)
	}
	trimmed := strings.TrimSpace(project)
	if trimmed == "" {
		return derived, nil
	}
	normalized := strings.Trim(filepath.ToSlash(trimmed), "/")
	if normalized != derived {
		return "", fmt.Errorf("project %q does not match canonical repository %q derived from work_dir %q", project, derived, workDir)
	}
	return derived, nil
}

func (m *Manager) cleanupDevContainerExec(repoRoot, execID string) {
	if m.cleanupExecHook != nil {
		m.cleanupExecHook(repoRoot, execID)
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.router.CleanupDevContainerExecution(cleanupCtx, repoRoot, execID); err != nil {
		slog.Debug("failed to clean up in-container processes",
			"repo_root", repoRoot,
			"exec_id", execID,
			"error", err,
		)
	}
}

func (m *Manager) runSync(ctx context.Context, project, workDir, command string, args []string, timeout time.Duration, forceDirect bool) (*SyncResult, error) {
	return m.runSyncWithOptions(ctx, project, workDir, command, args, timeout, forceDirect, false, false, "")
}

func (m *Manager) runSyncWithOptions(ctx context.Context, project, workDir, command string, args []string, timeout time.Duration, forceDirect, allowDuringScopedDispatch, requireDevContainer bool, exemptBGTaskID string) (*SyncResult, error) {
	resolvedDir, err := m.guard.ResolveDir(workDir)
	if err != nil {
		return nil, err
	}
	project, err = m.resolveCanonicalProject(project, workDir, resolvedDir)
	if err != nil {
		return nil, err
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))

	releaseSync, err := m.beginSyncActivityWithOptions(repoRoot, allowDuringScopedDispatch)
	if err != nil {
		return nil, err
	}
	defer releaseSync()

	effTimeout := clampTimeout(timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()
	unregisterCancel := m.registerSyncCancel(cancel)
	defer unregisterCancel()

	taskID := fmt.Sprintf("sync-%d", m.seq.Add(1))
	execID := fmt.Sprintf("%s-%d", taskID, time.Now().UnixNano())

	var executor runtime.Executor
	if forceDirect {
		executor = &runtime.DirectExecutor{}
	} else {
		executor, err = m.router.ResolveChecked(project, repoRoot)
		if err != nil {
			return nil, err
		}
		if requireDevContainer && executor.Mode() != runtime.ModeDevContainer {
			return nil, fmt.Errorf("devcontainer bridge fail-closed for %q: resolved executor mode is %s (expected devcontainer)", project, executor.Mode())
		}
	}
	slog.Debug("executing sync command",
		"task_id", taskID,
		"project", project,
		"runtime_mode", executor.Mode(),
		"repo_root", repoRoot,
		"work_dir", resolvedDir,
		"command", command,
	)

	filteredEnv := m.output.FilterEnv(os.Environ())
	var cmd *exec.Cmd
	if executor.Mode() == runtime.ModeDirect {
		tempDir, tmpErr := os.MkdirTemp("", "ws-direct-tmp-*")
		if tmpErr != nil {
			return nil, fmt.Errorf("create ephemeral sandbox temp dir: %w", tmpErr)
		}
		defer func() { _ = os.RemoveAll(tempDir) }()

		cmd, err = security.PrepareLandlockCommand(execCtx, security.LandlockCommandRequest{
			Config:   m.limits.Sandbox,
			RepoRoot: repoRoot,
			WorkDir:  resolvedDir,
			TempDir:  tempDir,
			Command:  command,
			Args:     args,
			Env:      filteredEnv,
		})
	} else {
		cmd, err = m.prepareDevContainerCommand(execCtx, executor, repoRoot, 1, 0, exemptBGTaskID, runtime.CommandSpec{
			ProjectName: project,
			RepoRoot:    repoRoot,
			WorkDir:     resolvedDir,
			ExecID:      execID,
			Command:     command,
			Args:        args,
			Env:         filteredEnv,
		})
	}
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			m.NotifyMissingTool("sync", resolvedDir, missingToolName(err, command), err)
		}
		return nil, err
	}

	procutil.ConfigureManagedProcessGroup(cmd)
	buf := m.newSyncOutputBuffer(taskID, nil)
	cmd.Stdout = buf
	cmd.Stderr = buf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			missing := missingToolName(err, command)
			missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, err)
			m.NotifyMissingTool("sync", resolvedDir, missing, missingErr)
			return nil, missingErr
		}
		return nil, fmt.Errorf("start command: %w", err)
	}

	cleanedUp := false
	waitErr, timedOut := waitForCommandContext(execCtx, cmd, func() {
		if executor.Mode() == runtime.ModeDevContainer {
			m.cleanupDevContainerExec(repoRoot, execID)
			cleanedUp = true
		}
	})
	// Always clean up tagged in-container processes on completion (including normal exit)
	// so detached background processes cannot survive past command return and bypass
	// post-run role write-policy enforcement.
	if !cleanedUp && executor.Mode() == runtime.ModeDevContainer {
		m.cleanupDevContainerExec(repoRoot, execID)
	}

	duration := time.Since(start)
	exitCode := procutil.ExtractExitCode(cmd, waitErr)
	inline, truncated, logPath, procErr := m.finalizeSyncOutput(taskID, buf)
	if procErr != nil {
		return nil, procErr
	}

	if exitCode == 127 && !timedOut {
		now := time.Now()
		m.dispatchNotification(notify.TaskCompletionEvent{
			TaskID:     taskID,
			Project:    project,
			WorkDir:    resolvedDir,
			Command:    command,
			Status:     string(BGStatusFailed),
			ExitCode:   exitCode,
			StartedAt:  start,
			FinishedAt: now,
			LogPath:    logPath,
			OutputTail: inline,
		})
	}

	slog.Debug("sync command finished",
		"task_id", taskID,
		"project", project,
		"runtime_mode", executor.Mode(),
		"exit_code", exitCode,
		"timed_out", timedOut,
		"duration_ms", duration.Milliseconds(),
	)

	return &SyncResult{
		ExitCode:    exitCode,
		Output:      inline,
		Truncated:   truncated,
		LogPath:     logPath,
		DurationMs:  duration.Milliseconds(),
		TimedOut:    timedOut,
		RuntimeMode: executor.Mode(),
	}, nil
}

// StartBG starts a long-running command inside a <host>/<owner>/<repo> directory in its own
// process group and returns its initial task metadata. Direct invocations of gh or tea are
// rejected so forge CLIs always run on the control plane via RunControlCLI.
func (m *Manager) StartBG(project, workDir, command string, timeout time.Duration) (*BGTaskInfo, error) {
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

	//Why: Generate the task ID before reserving the pending slot so pendingBGTaskRoots[id]
	// is tracked identically to StartExternalBG and acquireImplicitLifecycle can explicitly
	// exempt this task's own pending reservation by ID.
	id := fmt.Sprintf("bg-%d", m.seq.Add(1))
	commitBG, releaseBG, err := m.reserveBGSlotWithID(id, repoRoot, func() error {
		if m.activeLifecycle[repoRoot] > 0 {
			return fmt.Errorf("cannot start background task for %q while a Dev Container lifecycle operation is in progress", project)
		}
		if m.activeScopedDispatch[repoRoot] > 0 {
			return fmt.Errorf("cannot start background task for %q while a role-scoped subagent dispatch is active", project)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer releaseBG()

	effTimeout := clampTimeout(timeout, m.limits.DefaultBGTimeout, m.limits.MaxBGTimeout)
	taskCtx, cancel := context.WithTimeout(m.baseContext(), effTimeout)

	execID := fmt.Sprintf("%s-%d", id, time.Now().UnixNano())

	executor, err := m.router.ResolveChecked(project, repoRoot)
	if err != nil {
		cancel()
		return nil, err
	}
	filteredEnv := m.output.FilterEnv(os.Environ())
	var cmd *exec.Cmd
	var tempDir string
	cleanupTempDir := func() {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
	}
	if executor.Mode() == runtime.ModeDirect {
		var tmpErr error
		tempDir, tmpErr = os.MkdirTemp("", "ws-direct-tmp-*")
		if tmpErr != nil {
			cancel()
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
		cancel()
		cleanupTempDir()
		if errors.Is(err, exec.ErrNotFound) {
			m.NotifyMissingTool("start_bg", resolvedDir, missingToolName(err, "bash"), err)
		}
		return nil, err
	}

	var logFile *os.File
	var logPath string
	if logDir := m.output.LogDir(); logDir != "" {
		if mkErr := os.MkdirAll(logDir, 0o700); mkErr != nil {
			cancel()
			cleanupTempDir()
			return nil, fmt.Errorf("create task log dir: %w", mkErr)
		}
		logPath = filepath.Join(logDir, id+".log")
		f, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if openErr != nil {
			cancel()
			cleanupTempDir()
			return nil, fmt.Errorf("create background log file: %w", openErr)
		}
		logFile = f
	}

	procutil.ConfigureManagedProcessGroup(cmd)
	var redactFn func([]byte) []byte
	redactMaxLen := 0
	if m.output != nil {
		if redactMaxLen = m.output.MaxRedactValueLen(); redactMaxLen > 0 {
			redactFn = m.output.RedactSecrets
		}
	}
	buf := newLockedBufferWithRedactor(maxBGMemoryBytes, logFile, redactFn, redactMaxLen)
	cmd.Stdout = buf
	cmd.Stderr = buf

	//Why: Re-check shuttingDown immediately before cmd.Start() so shutdown races do not
	// spawn new child processes after Shutdown has already begun draining.
	if m.isShuttingDown() {
		cancel()
		cleanupTempDir()
		if logFile != nil {
			_ = logFile.Close()
		}
		if logPath != "" {
			_ = os.Remove(logPath)
		}
		return nil, errors.New("task manager is shutting down")
	}

	if err := cmd.Start(); err != nil {
		cancel()
		cleanupTempDir()
		if logFile != nil {
			_ = logFile.Close()
		}
		if logPath != "" {
			_ = os.Remove(logPath)
		}
		if errors.Is(err, exec.ErrNotFound) {
			missing := missingToolName(err, cmd.Path)
			missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, err)
			m.NotifyMissingTool("start_bg", resolvedDir, missing, missingErr)
			return nil, missingErr
		}
		return nil, fmt.Errorf("start background command: %w", err)
	}

	slog.Debug("started background task",
		"task_id", id,
		"project", project,
		"runtime_mode", executor.Mode(),
		"repo_root", repoRoot,
		"work_dir", resolvedDir,
	)

	bt := &bgTask{
		info: BGTaskInfo{
			ID:          id,
			Kind:        BGTaskKindShell,
			Project:     project,
			WorkDir:     resolvedDir,
			Command:     command,
			Status:      BGStatusRunning,
			StartedAt:   time.Now(),
			LogPath:     logPath,
			RuntimeMode: executor.Mode(),
		},
		repoRoot: repoRoot,
		execID:   execID,
		cmd:      cmd,
		cancel:   cancel,
		buf:      buf,
		logFile:  logFile,
		tempDir:  tempDir,
		doneCh:   make(chan struct{}),
	}

	if err := commitBG(id, bt); err != nil {
		return nil, err
	}

	go m.watchBGTask(taskCtx, bt)

	snapshot := bt.snapshot()
	return &snapshot, nil
}

// signalKill terminates bt's process group while the leader is un-reaped or
// pidfd-pinned; otherwise it falls back to cmd.Process.Kill() so unpinned
// platforms without WaitBeforeReap (such as Windows) still terminate the leader
// without racing raw kill(-pid) against PID reuse.
func (bt *bgTask) signalKill() {
	if bt == nil || bt.cmd == nil {
		return
	}
	bt.mu.Lock()
	signaled := false
	leaderExited := bt.leaderExited
	if !bt.reaped || bt.pgPin.Pinned() {
		procutil.KillProcessGroupOrProcess(bt.cmd, syscall.SIGKILL)
		signaled = true
	}
	bt.mu.Unlock()
	if !signaled && !leaderExited && procutil.OSProcessKillSafeAfterReap() && bt.cmd.Process != nil {
		_ = bt.cmd.Process.Kill()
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

	//Why: Pin the leader PID via pidfd on bt under bt.mu before spawning cmd.Wait()
	// so watchBGTask/signalKillBGTask can safely signal -pid even after leader exit
	// until the deferred Close() clears bt.pgPin under bt.mu.
	pgPin := pinProcessGroupFn(bt.cmd)
	bt.mu.Lock()
	bt.pgPin = pgPin
	bt.mu.Unlock()
	defer func() {
		bt.mu.Lock()
		pin := bt.pgPin
		bt.pgPin = nil
		bt.mu.Unlock()
		pin.Close()
	}()
	pinned := pgPin.Pinned()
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
		if !pinned {
			if waitBeforeReapFn(bt.cmd) {
				//Why: Without a pidfd pin, the leader is still an un-reaped zombie whose
				// PID/PGID cannot be reused yet. Quiesce any lingering same-PGID descendants,
				// invoke customCancel while still un-reaped, and then invoke beforeReap
				// (e.g. PreparedCommand.MarkReaped) BEFORE cmd.Wait() so a concurrent
				// KillBG/taskCtx.Done() invoking a non-Once customCancel after cmd.Wait()
				// starts cannot send raw kill(-pid) to a recycled PGID.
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
			} else if procutil.OSProcessKillSafeAfterReap() {
				//Why: Neither pidfd nor WaitBeforeReap is available, but this OS guarantees
				// race-free os.Process.Kill() concurrently with cmd.Wait() (Windows HANDLE /
				// Linux waitid). Mark bt.reaped before cmd.Wait() so KillBG/ctx.Done falls back
				// to cmd.Process.Kill() instead of racing raw kill(-pid) with reap, and notify
				// beforeReap so external guards (e.g. PreparedCommand) also suppress raw
				// kill(-pid) in customCancel() before cmd.Wait() begins.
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
		}
		err := bt.cmd.Wait()
		fireOnReaped()
		waitDone <- err
	}()

	var waitErr error
	timedOut := false
	cleanedUp := false
	select {
	case waitErr = <-waitDone:
	case <-taskCtx.Done():
		timedOut = errors.Is(taskCtx.Err(), context.DeadlineExceeded)
		//Why: Background tasks use ConfigureManagedProcessGroup (cmd.Cancel = nil) so
		// watchBGTask owns full process-group teardown (-pid) under bt.mu before reap
		// or while bt.pgPin prevents PID/PGID reuse.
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
		bt.signalKill()
		if bt.customCancel != nil {
			bt.customCancel()
		}
		if !cleanedUp && bt.info.RuntimeMode == runtime.ModeDevContainer {
			m.cleanupDevContainerExec(bt.repoRoot, bt.execID)
			cleanedUp = true
		}
	}
	//Why: Always quiesce lingering same-PGID descendants on completion while bt.pgPin
	// still prevents kernel PID/PGID reuse (matching the unpinned WaitBeforeReap path,
	// WaitWithContext, and Engine.Run) before releasing repo locks or running post hooks.
	bt.signalKill()
	// Always quiesce external background processes (e.g. Docker subagent containers
	// or detached/env-scrubbed child groups) before formatSummary / EnforceWritePolicy executes.
	if bt.customCancel != nil {
		bt.customCancel()
	}
	if !cleanedUp && bt.info.RuntimeMode == runtime.ModeDevContainer {
		m.cleanupDevContainerExec(bt.repoRoot, bt.execID)
	}

	now := time.Now()
	exitCode := procutil.ExtractExitCode(bt.cmd, waitErr)

	bt.mu.Lock()
	wasKilled := bt.killRequested
	logPath := bt.info.LogPath
	bt.mu.Unlock()

	var finalStatus BGStatus
	switch {
	case waitErr == nil || (errors.Is(waitErr, exec.ErrWaitDelay) && exitCode == 0):
		finalStatus = BGStatusCompleted
	case wasKilled:
		finalStatus = BGStatusKilled
	case timedOut:
		finalStatus = BGStatusTimedOut
	default:
		finalStatus = BGStatusFailed
	}

	if bt.flushFn != nil {
		bt.flushFn()
		bt.flushFn = nil
	}
	bt.buf.Flush()

	outputTail := string(bt.buf.Tail(notifyTailBytes))
	var trustedSessionID string
	if bt.formatSummary != nil {
		rawOut := bt.buf.Bytes()
		if bt.buf.Truncated() && logPath != "" {
			if head := readLogHeader(logPath, 4096); len(head) > 0 {
				combined := make([]byte, 0, len(head)+1+len(rawOut))
				combined = append(combined, head...)
				combined = append(combined, '\n')
				combined = append(combined, rawOut...)
				rawOut = combined
			}
		}
		if summary := strings.TrimSpace(bt.formatSummary(rawOut)); summary != "" {
			trustedSessionID = extractTrustedSummarySessionID(summary)
			// bt.buf.Write tees to bt.logFile automatically when a log file is attached.
			_, _ = bt.buf.Write([]byte("\n\n=== SUBAGENT SUMMARY ===\n" + summary + "\n"))
			bt.buf.Flush()
			outputTail = truncateUTF8(summary, notifyTailBytes)
		}
	}

	// Run completion hooks (e.g. clone cleanup, review lock release, write-policy
	// rollback) BEFORE publishing terminal status and closing doneCh so callers
	// observing terminal status via WaitBG/KillBG/ListBG never race with cleanup.
	if bt.onComplete != nil {
		bt.onComplete(finalStatus)
	}
	closeResources()

	bt.mu.Lock()
	bt.info.ExitCode = exitCode
	bt.info.FinishedAt = &now
	bt.info.Status = finalStatus
	if trustedSessionID != "" {
		bt.info.SessionID = trustedSessionID
	}
	snap := bt.info
	bt.mu.Unlock()

	// Prune finished tasks before closing doneCh so callers waking from WaitBG
	// always observe the retention limit deterministically.
	m.mu.Lock()
	m.pruneFinishedLocked()
	m.mu.Unlock()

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
		"duration_ms", now.Sub(snap.StartedAt).Milliseconds(),
	)

	m.dispatchNotification(notify.TaskCompletionEvent{
		TaskID:     snap.ID,
		Project:    snap.Project,
		WorkDir:    snap.WorkDir,
		Command:    snap.Command,
		Status:     string(snap.Status),
		ExitCode:   snap.ExitCode,
		StartedAt:  snap.StartedAt,
		FinishedAt: now,
		LogPath:    snap.LogPath,
		OutputTail: outputTail,
	})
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
		finished := bt.info.Status != BGStatusRunning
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
		if bt.info.Status != BGStatusRunning {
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
		if line == "Final Output:" || strings.HasPrefix(line, "Final Output:") {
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
			if rmErr := os.Remove(fullPath); rmErr == nil {
				removed++
			}
		}
	}
	return removed
}

func (m *Manager) lookupBGTask(id string, authorize func(project string) error) (*bgTask, error) {
	m.mu.Lock()
	bt, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("background task %q not found (call bg_task with action=\"list\" to inspect active/retained task IDs; completed tasks may have been evicted or expired)", id)
	}
	if authorize != nil {
		if err := authorize(bt.snapshot().Project); err != nil {
			return nil, err
		}
	}
	return bt, nil
}

// PollBG returns incremental output starting at offset along with the task's current status.
func (m *Manager) PollBG(id string, offset int64, maxBytes int) (*PollResult, error) {
	return m.PollBGAuthorized(id, offset, maxBytes, nil)
}

// PollBGAuthorized atomically resolves task id, authorizes its owning project via authorize
// on that exact task reference, and returns incremental output starting at offset.
func (m *Manager) PollBGAuthorized(id string, offset int64, maxBytes int, authorize func(project string) error) (*PollResult, error) {
	bt, err := m.lookupBGTask(id, authorize)
	if err != nil {
		return nil, err
	}

	return m.pollBGTask(bt, offset, maxBytes), nil
}

func (m *Manager) pollBGTask(bt *bgTask, offset int64, maxBytes int) *PollResult {
	if m.router != nil {
		m.router.TouchDevContainerIfTracked(bt.repoRoot)
	}

	if maxBytes <= 0 {
		maxBytes = 32768
	}
	chunk, nextOffset, truncated := bt.buf.Slice(offset, maxBytes)
	return &PollResult{
		Task:       bt.snapshot(),
		Output:     string(chunk),
		NextOffset: nextOffset,
		Truncated:  truncated,
	}
}

// WaitProgressEvent describes a periodic heartbeat emitted while WaitBGWithOptions is blocking.
type WaitProgressEvent struct {
	TaskID    string
	Status    BGStatus
	Elapsed   time.Duration
	WaitLimit time.Duration
}

const (
	minWaitProgressInterval = 100 * time.Millisecond
	progressShutdownGrace   = 250 * time.Millisecond
)

func effectiveWaitProgressInterval(override, defaultInterval, effWait time.Duration) time.Duration {
	if effWait <= 0 {
		return 0
	}
	if override > 0 {
		if override >= effWait {
			return 0
		}
		return override
	}
	if defaultInterval <= 0 {
		return 0
	}
	if defaultInterval >= effWait {
		adaptive := effWait / 2
		if adaptive < minWaitProgressInterval {
			adaptive = minWaitProgressInterval
		}
		if adaptive >= effWait {
			return 0
		}
		return adaptive
	}
	return defaultInterval
}

// WaitBGOptions configures blocking wait behavior for bg_task(action="wait").
type WaitBGOptions struct {
	WaitTimeout      time.Duration
	MaxWaitOverride  time.Duration // optional per-client soft cap; effective max = min(global, override) when > 0
	ProgressInterval time.Duration // optional explicit heartbeat cadence override (>= effWait suppresses heartbeats); when <= 0, defaults to manager BGWaitProgressInterval with adaptive fallback for short waits
	// OnProgress is invoked asynchronously on a serialized worker goroutine while waiting.
	// Implementations must honor the passed context's cancellation promptly; WaitBGWithOptions
	// cancels the context and waits up to progressShutdownGrace before returning, after which
	// an uncooperative callback that ignores ctx cancellation may continue running until it returns.
	OnProgress func(context.Context, WaitProgressEvent)
	// Authorize, when non-nil, is invoked with the resolved task's canonical project ID
	// before blocking or returning output, preventing ID-lookup TOCTOU races.
	Authorize func(project string) error
}

// WaitBG blocks until the background task finishes, waitTimeout elapses, or ctx is cancelled,
// then returns the latest incremental output and task state.
func (m *Manager) WaitBG(ctx context.Context, id string, offset int64, maxBytes int, waitTimeout time.Duration) (*PollResult, error) {
	return m.WaitBGWithOptions(ctx, id, offset, maxBytes, WaitBGOptions{WaitTimeout: waitTimeout})
}

// WaitBGWithOptions blocks until the background task finishes, the effective wait timeout elapses
// (clamped to global execution.max_bg_wait_timeout and optional per-client MaxWaitOverride), or
// ctx is cancelled, optionally invoking OnProgress on a periodic heartbeat while waiting.
// Reaching the wait timeout always returns a normal incremental PollResult without error.
func (m *Manager) WaitBGWithOptions(ctx context.Context, id string, offset int64, maxBytes int, opts WaitBGOptions) (*PollResult, error) {
	bt, err := m.lookupBGTask(id, opts.Authorize)
	if err != nil {
		return nil, err
	}

	effMax := m.limits.MaxBGWaitTimeout
	if opts.MaxWaitOverride > 0 && opts.MaxWaitOverride < effMax {
		effMax = opts.MaxWaitOverride
	}
	effDefault := m.limits.DefaultBGWaitTimeout
	if effDefault > effMax {
		effDefault = effMax
	}
	effWait := clampTimeout(opts.WaitTimeout, effDefault, effMax)

	startedAt := time.Now()
	timer := time.NewTimer(effWait)
	defer timer.Stop()

	var (
		tickCh     <-chan time.Time
		progressCh chan WaitProgressEvent
	)
	if opts.OnProgress != nil {
		interval := effectiveWaitProgressInterval(opts.ProgressInterval, m.limits.BGWaitProgressInterval, effWait)
		if interval > 0 {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			tickCh = ticker.C

			progressCtx, cancelProgress := context.WithCancel(ctx)
			progressCh = make(chan WaitProgressEvent, 1)
			workerDone := make(chan struct{})
			go func() {
				defer close(workerDone)
				for {
					select {
					case <-progressCtx.Done():
						return
					case ev := <-progressCh:
						if progressCtx.Err() != nil {
							return
						}
						opts.OnProgress(progressCtx, ev)
					}
				}
			}()
			defer func() {
				cancelProgress()
				grace := time.NewTimer(progressShutdownGrace)
				defer grace.Stop()
				select {
				case <-workerDone:
				case <-grace.C:
				}
			}()
		}
	}

waitLoop:
	for {
		select {
		case <-bt.doneCh:
			break waitLoop
		case <-timer.C:
			break waitLoop
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tickCh:
			ev := WaitProgressEvent{
				TaskID:    id,
				Status:    bt.snapshot().Status,
				Elapsed:   time.Since(startedAt),
				WaitLimit: effWait,
			}
			select {
			case progressCh <- ev:
			default:
				// Drop/coalesce while a previous heartbeat is still in flight so waitLoop never stalls.
			}
		}
	}

	// Read directly from the held task reference so WaitBG never fails with "not found"
	// if the finished task was pruned from m.tasks before doneCh closed.
	return m.pollBGTask(bt, offset, maxBytes), nil
}

// KillBG terminates a background task and its entire process group.
func (m *Manager) KillBG(id string) (*BGTaskInfo, error) {
	return m.KillBGAuthorized(id, nil)
}

// KillBGAuthorized atomically resolves task id, authorizes its owning project via authorize
// on that exact task reference, and terminates the task and its process group.
func (m *Manager) KillBGAuthorized(id string, authorize func(project string) error) (*BGTaskInfo, error) {
	bt, err := m.lookupBGTask(id, authorize)
	if err != nil {
		return nil, err
	}

	m.signalKillBGTask(bt)
	select {
	case <-bt.doneCh:
	case <-time.After(3 * time.Second):
	}

	snap := bt.snapshot()
	return &snap, nil
}

func (m *Manager) signalKillBGTask(bt *bgTask) {
	bt.mu.Lock()
	alreadyDone := bt.info.Status != BGStatusRunning
	if !alreadyDone {
		bt.killRequested = true
	}
	bt.mu.Unlock()

	if !alreadyDone {
		bt.cancel()
		//Why: Background tasks use ConfigureManagedProcessGroup (cmd.Cancel = nil);
		// kill the entire process group (-pid) under bt.mu while !bt.reaped or while
		// bt.pgPin prevents kernel PID/PGID reuse.
		bt.signalKill()
		if bt.customCancel != nil {
			bt.customCancel()
		}
	}
}

// TaskProject returns the canonical project ID associated with background task id, if found.
func (m *Manager) TaskProject(id string) (string, bool) {
	m.mu.Lock()
	bt, ok := m.tasks[strings.TrimSpace(id)]
	m.mu.Unlock()
	if !ok {
		return "", false
	}
	return bt.snapshot().Project, true
}

// ListBG returns snapshots of all tracked background tasks ordered by start time.
func (m *Manager) ListBG() []BGTaskInfo {
	m.mu.Lock()
	list := make([]BGTaskInfo, 0, len(m.tasks))
	for _, bt := range m.tasks {
		list = append(list, bt.snapshot())
	}
	m.mu.Unlock()

	sort.Slice(list, func(i, j int) bool {
		return list[i].StartedAt.Before(list[j].StartedAt)
	})
	return list
}

// Shutdown terminates all running background and in-flight synchronous tasks cleanly
// and waits briefly for in-flight notifications.
func (m *Manager) Shutdown() {
	_ = m.shutdown(true)
}

// ShutdownWithStatus terminates all running background and in-flight synchronous tasks,
// waits briefly for in-flight notifications, and reports whether all running tasks
// drained within the shutdown window. Callers (such as main.go) are responsible for
// closing ControlCredentials after any dependent engines (e.g. subagent.Engine) also shut down.
func (m *Manager) ShutdownWithStatus() bool {
	return m.shutdown(false)
}

func (m *Manager) shutdown(closeCreds bool) bool {
	m.mu.Lock()
	m.shuttingDown = true
	shutdownCancel := m.shutdownCancel
	runningTasks := make([]*bgTask, 0, len(m.tasks))
	for _, bt := range m.tasks {
		bt.mu.Lock()
		running := bt.info.Status == BGStatusRunning
		if running {
			//Why: Set killRequested before shutdownCancel() fires so watchBGTask records
			// BGStatusKilled instead of racing with context cancellation and recording BGStatusFailed.
			bt.killRequested = true
		}
		bt.mu.Unlock()
		if running {
			runningTasks = append(runningTasks, bt)
		}
	}
	syncCancels := make([]context.CancelFunc, 0, len(m.syncCancels))
	for id, cancelFn := range m.syncCancels {
		syncCancels = append(syncCancels, cancelFn)
		delete(m.syncCancels, id)
	}
	m.mu.Unlock()

	if shutdownCancel != nil {
		shutdownCancel()
	}
	for _, cancelFn := range syncCancels {
		cancelFn()
	}

	// Kill running tasks concurrently and wait for sync tasks, pending BG startup
	// reservations, committed watchBGTask goroutines (including OnComplete hooks), and
	// each running task's doneCh within a single bounded 4s drain window.
	//Why: Waiting directly on bgWG, pendingBGWG, syncWG, and bt.doneCh (rather than
	// KillBG's 3s silent-timeout wrapper) eliminates false-positive drained=true reports
	// when a task or OnComplete hook takes longer than 3s to finalize.
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer drainCancel()

	var allTasksDrained atomic.Bool
	allTasksDrained.Store(true)
	var killWG sync.WaitGroup
	killWG.Add(3)
	go func() {
		defer killWG.Done()
		m.syncWG.Wait()
	}()
	go func() {
		defer killWG.Done()
		m.pendingBGWG.Wait()
	}()
	go func() {
		defer killWG.Done()
		m.bgWG.Wait()
	}()
	for _, bt := range runningTasks {
		killWG.Add(1)
		go func(bt *bgTask) {
			defer killWG.Done()
			m.signalKillBGTask(bt)
			select {
			case <-bt.doneCh:
			case <-drainCtx.Done():
				allTasksDrained.Store(false)
			}
		}(bt)
	}
	killDone := make(chan struct{})
	go func() {
		killWG.Wait()
		close(killDone)
	}()
	drained := false
	select {
	case <-killDone:
		drained = allTasksDrained.Load()
	case <-drainCtx.Done():
	}

	done := make(chan struct{})
	go func() {
		m.notifyWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}

	//Why: Only remove ephemeral control credential/askpass files inside standalone Shutdown
	// once all background and sync tasks have actually drained; otherwise a still-running
	// child could fail mid-flight and main.go's ordered defer will close creds after subagents exit.
	if closeCreds {
		if drained {
			if creds := m.controlCredentials(); creds != nil {
				creds.Close()
			}
		} else {
			slog.Warn("skipping early control credentials cleanup because tasks did not finish draining within shutdown window")
		}
	}
	return drained
}

func (bt *bgTask) snapshot() BGTaskInfo {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	cp := bt.info
	if bt.info.FinishedAt != nil {
		t := *bt.info.FinishedAt
		cp.FinishedAt = &t
	}
	return cp
}

func clampTimeout(requested, def, max time.Duration) time.Duration {
	d := requested
	if d <= 0 {
		d = def
	}
	if max > 0 && d > max {
		return max
	}
	return d
}

func missingToolName(err error, fallback string) string {
	var execErr *exec.Error
	if errors.As(err, &execErr) && strings.TrimSpace(execErr.Name) != "" {
		return execErr.Name
	}
	return fallback
}

func readLogHeader(path string, maxBytes int) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, maxBytes)
	n, _ := f.Read(buf)
	if n <= 0 {
		return nil
	}
	return buf[:n]
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const suffix = "\n... [truncated]"
	limit := maxBytes - len(suffix)
	if limit <= 0 {
		return s[:maxBytes]
	}
	cut := 0
	for i := range s {
		if i > limit {
			break
		}
		cut = i
	}
	if cut == 0 {
		return suffix
	}
	return strings.TrimRight(s[:cut], " \t\r\n") + suffix
}

// TailBG returns the latest snapshot and up to maxBytes of the most recent cleaned output
// for a background task (ideal for status UIs that always want the latest progress/summary).
func (m *Manager) TailBG(id string, maxBytes int) (*PollResult, error) {
	return m.TailBGAuthorized(id, maxBytes, nil)
}

// TailBGAuthorized atomically resolves task id and authorizes its owning project via
// authorize BEFORE reading or copying any task output.
//
// Why: Checking visibility after TailBG copies task output wastes work and creates a
// task-existence oracle for project-restricted dashboard clients.
func (m *Manager) TailBGAuthorized(id string, maxBytes int, authorize func(project string) error) (*PollResult, error) {
	if maxBytes <= 0 {
		maxBytes = 32768
	}
	m.mu.Lock()
	bt, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("background task %q not found", id)
	}
	if authorize != nil {
		bt.mu.Lock()
		project := bt.info.Project
		bt.mu.Unlock()
		if err := authorize(project); err != nil {
			return nil, err
		}
	}
	tail := bt.buf.Tail(maxBytes)
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	total := bt.buf.TotalLen()
	return &PollResult{
		Task:       bt.snapshot(),
		Output:     security.CleanTerminalOutput(string(tail)),
		NextOffset: total,
		Truncated:  total > int64(len(tail)),
	}, nil
}

// reserveBGSlot atomically reserves a background-task concurrency slot under m.mu.
// Callers must defer release() and invoke commit(id, bt) once cmd.Start() succeeds;
// commit re-checks m.shuttingDown in the same critical section and terminates the
// child process group if Shutdown() raced with task startup.
func (m *Manager) reserveBGSlot(repoRoot string, extraCheckLocked func() error) (commit func(id string, bt *bgTask) error, release func(), err error) {
	return m.reserveBGSlotWithID("", repoRoot, extraCheckLocked)
}

func (m *Manager) reserveBGSlotWithID(taskID, repoRoot string, extraCheckLocked func() error) (commit func(id string, bt *bgTask) error, release func(), err error) {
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
			// ShutdownWithStatus never reports drained=true while abort cleanup is in flight.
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
		if m.activeLifecycle[trimmedRoot] > 0 || m.activeSync[trimmedRoot] > 0 || m.activeScopedDispatch[trimmedRoot] > 0 || m.pendingBGRoots[trimmedRoot] > 0 {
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

func (m *Manager) newSyncOutputBuffer(taskID string, creds *ControlCredentials) *lockedBuffer {
	return m.newSyncOutputBufferWithLimit(taskID, creds, maxSyncMemoryBytes)
}

func (m *Manager) newSyncOutputBufferWithLimit(taskID string, creds *ControlCredentials, maxBytes int) *lockedBuffer {
	overlap := defaultRedactOverlapBytes
	if m.output != nil {
		if outLen := m.output.MaxRedactValueLen(); outLen > overlap {
			overlap = outLen
		}
	}
	var redactFn func([]byte) []byte
	if creds != nil {
		if credsLen := creds.RedactMaxLen(); credsLen > overlap {
			overlap = credsLen
		}
		redactFn = func(b []byte) []byte {
			return m.output.RedactSecrets(creds.RedactSecrets(b))
		}
	} else if m.output != nil {
		redactFn = m.output.RedactSecrets
	}
	buf := newLockedBufferWithRedactor(maxBytes, nil, redactFn, overlap)
	if m.output != nil && m.output.LogDir() != "" {
		buf.onSpill = func() (*os.File, string, error) {
			f, path, err := m.output.OpenTaskLog(taskID)
			if err != nil {
				return nil, "", err
			}
			m.mu.Lock()
			if m.activeSyncLogs == nil {
				m.activeSyncLogs = make(map[string]struct{})
			}
			m.activeSyncLogs[path] = struct{}{}
			m.mu.Unlock()
			return f, path, nil
		}
	}
	return buf
}

func (m *Manager) finalizeSyncOutput(taskID string, buf *lockedBuffer) (inline string, truncated bool, logPath string, err error) {
	_ = buf.Close()
	if spilled := buf.SpilledPath(); spilled != "" {
		defer func() {
			m.mu.Lock()
			delete(m.activeSyncLogs, spilled)
			m.mu.Unlock()
		}()
		inline, truncated, err = m.output.FormatSpilledLog(spilled, buf.TotalLen())
		return inline, truncated, spilled, err
	}
	return m.output.Process(taskID, buf.Bytes())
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
	if bt.customCancel != nil {
		bt.customCancel()
	}
	if bt.cmd != nil && bt.cmd.Process != nil {
		_ = bt.cmd.Wait()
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
		_ = os.Remove(bt.info.LogPath)
	}
	if bt.tempDir != "" {
		_ = os.RemoveAll(bt.tempDir)
	}
	if bt.onComplete != nil {
		bt.onComplete(BGStatusKilled)
	}
}

// prepareDevContainerCommand runs executor.PrepareCommand and, whenever repoRoot does not
// already have a tracked running Dev Container, acquires an exclusive per-repo lifecycle
// guard across ValidateDevContainerConfig + implicit `devcontainer up` so concurrent direct
// commands (such as run_python) cannot mutate .devcontainer/devcontainer.json mid-validation.
func (m *Manager) prepareDevContainerCommand(
	ctx context.Context,
	executor runtime.Executor,
	repoRoot string,
	ownSyncCount int,
	ownPendingBGCount int,
	exemptBGTaskID string,
	spec runtime.CommandSpec,
) (*exec.Cmd, error) {
	if repoRoot != "" && !m.router.IsDevContainerTracked(repoRoot) {
		releaseLifecycle, err := m.acquireImplicitLifecycle(repoRoot, ownSyncCount, ownPendingBGCount, exemptBGTaskID)
		if err != nil {
			return nil, err
		}
		defer releaseLifecycle()
	}
	return executor.PrepareCommand(ctx, spec)
}

func (m *Manager) acquireImplicitLifecycle(repoRoot string, ownSyncCount, ownPendingBGCount int, exemptBGTaskID string) (func(), error) {
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errors.New("task manager is shutting down")
	}
	if m.activeLifecycle[repoRoot] > 0 {
		m.mu.Unlock()
		return nil, fmt.Errorf("cannot start Dev Container for %q while another lifecycle operation is in progress", repoRoot)
	}
	effectivePending := m.pendingBGRoots[repoRoot]
	if exemptBGTaskID != "" && m.pendingBGTaskRoots[exemptBGTaskID] == repoRoot && effectivePending > 0 {
		effectivePending--
	}
	if m.activeSync[repoRoot] > ownSyncCount || effectivePending > ownPendingBGCount {
		m.mu.Unlock()
		return nil, fmt.Errorf("cannot implicitly start Dev Container for %q while other commands are active on the repository; wait for active commands to finish or call devcontainer_control(action=\"up\")", repoRoot)
	}
	for btID, bt := range m.tasks {
		if exemptBGTaskID != "" && btID == exemptBGTaskID {
			continue
		}
		bt.mu.Lock()
		status := bt.info.Status
		repo := bt.repoRoot
		bt.mu.Unlock()
		if status == BGStatusRunning && repo == repoRoot {
			m.mu.Unlock()
			return nil, fmt.Errorf("cannot implicitly start Dev Container for %q while background tasks are running on the repository", repoRoot)
		}
	}
	if m.activeLifecycle == nil {
		m.activeLifecycle = make(map[string]int)
	}
	m.activeLifecycle[repoRoot]++
	m.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.activeLifecycle[repoRoot]--
			if m.activeLifecycle[repoRoot] <= 0 {
				delete(m.activeLifecycle, repoRoot)
			}
			m.mu.Unlock()
		})
	}, nil
}

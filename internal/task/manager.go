package task

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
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
	DefaultSyncTimeout               time.Duration
	MaxSyncTimeout                   time.Duration
	MaxSyncTasks                     int
	MaxBGTasks                       int
	MaxRetainedBGTasks               int
	BGTaskRetention                  time.Duration
	DefaultBGTimeout                 time.Duration
	MaxBGTimeout                     time.Duration
	DefaultBGWaitTimeout             time.Duration
	MaxBGWaitTimeout                 time.Duration
	BGWaitProgressInterval           time.Duration
	TaskLogRetention                 time.Duration
	ControlCLI                       ControlCLIPolicy
	WorkflowGuidanceEnabled          bool
	WorkflowGuidanceConfirmationMode workflow.ConfirmationMode
	//Why: 0 explicitly disables the periodic diff/full review lesson reminder
	// while config.Default() supplies the default interval (4).
	ReviewLessonReminderInterval int
	Sandbox                      security.SandboxConfig
	Notifications                NotificationPolicy
}

// SyncResult captures the outcome of a synchronous command execution.
type SyncResult struct {
	ExitCode    int          `json:"exit_code"`
	Output      string       `json:"output"`
	Truncated   bool         `json:"truncated"`
	LogPath     string       `json:"log_path,omitempty"`
	LogID       string       `json:"log_id,omitempty"`
	DurationMs  int64        `json:"duration_ms"`
	TimedOut    bool         `json:"timed_out"`
	RuntimeMode runtime.Mode `json:"runtime_mode"`
	Warnings    []string     `json:"warnings,omitempty"`
}

// BGStatus describes the lifecycle state of a background task.
type BGStatus string

const (
	BGStatusQueued    BGStatus = "queued"
	BGStatusRunning   BGStatus = "running"
	BGStatusCompleted BGStatus = "completed"
	BGStatusFailed    BGStatus = "failed"
	BGStatusKilled    BGStatus = "killed"
	BGStatusTimedOut  BGStatus = "timed_out"
)

// IsActiveBGStatus reports whether s represents an in-flight (queued or running) task.
func IsActiveBGStatus(s BGStatus) bool {
	return s == BGStatusQueued || s == BGStatusRunning
}

// IsTerminalBGStatus reports whether s represents a completed terminal task state.
func IsTerminalBGStatus(s BGStatus) bool {
	return s == BGStatusCompleted || s == BGStatusFailed || s == BGStatusKilled || s == BGStatusTimedOut
}

func isActiveBGStatus(s BGStatus) bool {
	return IsActiveBGStatus(s)
}

func isTerminalBGStatus(s BGStatus) bool {
	return IsTerminalBGStatus(s)
}

// BGTaskKind categorizes the origin of a background task so workflow evidence
// checks can distinguish real shell/test runs from clone/lifecycle/subagent jobs.
type BGTaskKind string

const (
	BGTaskKindShell        BGTaskKind = "shell"
	BGTaskKindClone        BGTaskKind = "clone"
	BGTaskKindGit          BGTaskKind = "git"
	BGTaskKindDevContainer BGTaskKind = "devcontainer"
	BGTaskKindReview       BGTaskKind = "review"
	BGTaskKindSubagent     BGTaskKind = "subagent"
	BGTaskKindExternal     BGTaskKind = "external"
)

// BGTaskInfo is an immutable snapshot of a background task's metadata.
type BGTaskInfo struct {
	ID               string       `json:"id"`
	Kind             BGTaskKind   `json:"kind,omitempty"`
	Project          string       `json:"project,omitempty"`
	OwnerClientID    string       `json:"owner_client_id,omitempty"`
	SharedOutput     bool         `json:"shared_output,omitempty"`
	WorkDir          string       `json:"work_dir"`
	Command          string       `json:"command"`
	Status           BGStatus     `json:"status"`
	ExitCode         int          `json:"exit_code"`
	HeadSHA          string       `json:"head_sha,omitempty"`
	StartedAt        time.Time    `json:"started_at"`
	FinishedAt       *time.Time   `json:"finished_at,omitempty"`
	LogPath          string       `json:"log_path,omitempty"`
	SessionID        string       `json:"session_id,omitempty"`
	RuntimeMode      runtime.Mode `json:"runtime_mode"`
	TotalBytes       int64        `json:"total_bytes,omitempty"`
	WorkflowGuidance string       `json:"workflow_guidance,omitempty"`
}

// PollResult returns incremental output and updated state for a background task.
type PollResult struct {
	Task       BGTaskInfo `json:"task"`
	Output     string     `json:"output"`
	NextOffset int64      `json:"next_offset"`
	TotalBytes int64      `json:"total_bytes"`
	Truncated  bool       `json:"truncated"`
}

// Manager coordinates synchronous and process-group-backed background command execution.
type Manager struct {
	guard             *security.PathGuard
	router            *runtime.Router
	output            *security.OutputProcessor
	limits            Limits
	controlPolicy     *compiledControlCLIPolicy
	notifyPolicy      compiledNotificationPolicy
	credentials       *ControlCredentials
	allowedCloneHosts []string

	mu                     sync.Mutex
	tasks                  map[string]*bgTask
	activeSync             map[string]int
	activeSyncTotal        int
	activeSyncLogs         map[string]struct{}
	spilledLogs            map[string]spilledLogEntry
	spilledLogOrder        []string
	activeLifecycle        map[string]int
	activeScopedDispatch   map[string]int
	activeReviewWorktrees  map[string]int
	repoWriteLocks         map[string]chan struct{}
	repoWriteWaiters       map[string]int
	activeGitWrite         map[string]string
	activeSyncGitWrite     map[string]int
	activeRepoRead         map[string]int
	verifiedEvidence       map[string]verifiedEvidenceEntry
	reviewLessonCounters   map[string]reviewLessonCounterEntry
	pendingBG              int
	pendingBGRoots         map[string]int
	pendingReadOnlyBGRoots map[string]int
	pendingBGTaskRoots     map[string]string
	syncCancels            map[uint64]context.CancelFunc
	notifier               notify.Notifier
	shuttingDown           bool
	shutdownCtx            context.Context
	shutdownCancel         context.CancelFunc
	syncWG                 drainCounter
	pendingBGWG            drainCounter
	bgWG                   drainCounter
	queuedFinalizeWG       drainCounter
	notifyWG               drainCounter
	seq                    atomic.Uint64
	cleanupExecHook        func(repoRoot, execID string)
	prepareSyncCmdHook     func(cmd *exec.Cmd) *exec.Cmd
}

type bgTask struct {
	info             BGTaskInfo
	repoRoot         string
	execID           string
	cmd              *exec.Cmd
	readOnly         bool
	cancel           context.CancelFunc
	buf              *lockedBuffer
	logFile          *os.File
	tempDir          string
	doneCh           chan struct{}
	customCancel     func()
	formatSummary    func([]byte) string
	redactFn         func(string) string
	beforeReap       func()
	onReaped         func()
	onComplete       func(BGStatus)
	flushFn          func()
	mu               sync.Mutex
	pgPin            *procutil.ProcessGroupPin
	safePostReapKill bool
	renderedSummary  string
	summaryMu        sync.Mutex
	liveSummary      *liveSummaryState
	notifyOverride   *bool
	killRequested    bool
	killRequestedAt  time.Time
	queuedFinalizing bool
	runCompleted     bool
	leaderExited     bool
	reaped           bool
	trackedInBGWG    bool
}

// NewManager creates a task Manager.
func NewManager(guard *security.PathGuard, router *runtime.Router, output *security.OutputProcessor, limits Limits) *Manager {
	if limits.DefaultSyncTimeout <= 0 {
		limits.DefaultSyncTimeout = 30 * time.Second
	}
	if limits.MaxSyncTimeout <= 0 {
		limits.MaxSyncTimeout = 5 * time.Minute
	}
	if limits.MaxSyncTasks <= 0 {
		limits.MaxSyncTasks = 16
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
		output = security.NewOutputProcessor("", 32768, defaultSensitiveEnvKeywords)
	}
	if router != nil {
		router.SetEnvFilterIfUnset(output.FilterEnv)
	}
	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	return &Manager{
		guard:                  guard,
		router:                 router,
		output:                 output,
		limits:                 limits,
		controlPolicy:          compileControlCLIPolicy(limits.ControlCLI),
		notifyPolicy:           compileNotificationPolicy(limits.Notifications),
		tasks:                  make(map[string]*bgTask),
		activeSync:             make(map[string]int),
		activeSyncLogs:         make(map[string]struct{}),
		activeLifecycle:        make(map[string]int),
		activeScopedDispatch:   make(map[string]int),
		activeReviewWorktrees:  make(map[string]int),
		activeGitWrite:         make(map[string]string),
		activeSyncGitWrite:     make(map[string]int),
		activeRepoRead:         make(map[string]int),
		verifiedEvidence:       make(map[string]verifiedEvidenceEntry),
		reviewLessonCounters:   make(map[string]reviewLessonCounterEntry),
		pendingBGRoots:         make(map[string]int),
		pendingReadOnlyBGRoots: make(map[string]int),
		pendingBGTaskRoots:     make(map[string]string),
		syncCancels:            make(map[uint64]context.CancelFunc),
		shutdownCtx:            shutdownCtx,
		shutdownCancel:         shutdownCancel,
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

	//Why: Redact registered secret values across command and metadata fields before
	// dispatching to external email/webhook channels (not only stream OutputTail).
	if m.output != nil {
		event.Command = string(m.output.RedactSecrets([]byte(event.Command)))
		event.WorkDir = string(m.output.RedactSecrets([]byte(event.WorkDir)))
		event.Project = string(m.output.RedactSecrets([]byte(event.Project)))
		event.OutputTail = string(m.output.RedactSecrets([]byte(event.OutputTail)))
		event.WorkflowGuidance = string(m.output.RedactSecrets([]byte(event.WorkflowGuidance)))
	}

	go func() {
		defer m.notifyWG.Done()
		if err := notifier.NotifyTaskCompleted(context.Background(), event); err != nil {
			slog.Warn("failed to deliver task notification", "task_id", event.TaskID, "error", err)
		}
	}()
}

// WorkflowGuidanceEnabled reports whether opt-in soft workflow_guidance
// responses and completion notifications are enabled on this manager.
func (m *Manager) WorkflowGuidanceEnabled() bool {
	return m != nil && m.limits.WorkflowGuidanceEnabled
}

// WorkflowGuidanceConfirmationMode returns the effective confirmation mode for
// opt-in workflow_guidance, failing safe to owner_check when unset or invalid.
func (m *Manager) WorkflowGuidanceConfirmationMode() workflow.ConfirmationMode {
	if m == nil {
		return workflow.ConfirmationModeOwnerCheck
	}
	return workflow.NormalizeConfirmationMode(string(m.limits.WorkflowGuidanceConfirmationMode))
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
	f, err := security.OpenTaskLogReadOnly(path)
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
		//Why: Even when maxBytes cannot fit the truncation marker, walk back to a valid
		// UTF-8 rune boundary so small max_bytes requests never split a multi-byte rune.
		cut := 0
		for i := range s {
			if i > maxBytes {
				break
			}
			cut = i
		}
		return s[:cut]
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

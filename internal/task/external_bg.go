package task

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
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

// WriteFlusher is an io.Writer that buffers transformed output (such as streaming
// JSONL log compaction) and must be flushed before summary parsing and log close.
type WriteFlusher interface {
	io.Writer
	Flush() error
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
	HeadSHA                   string
	WorkflowGuidance          string
	//Why: Lazy guidance callback evaluated only after admission, Prepare, cmd.Start,
	// and commitBG all succeed so side-effecting guidance (like review round counters)
	// never mutates state on failed starts.
	WorkflowGuidanceFn        func() string
	RuntimeMode               runtime.Mode
	Timeout                   time.Duration
	AllowDuringScopedDispatch bool
	// AllowDuringRepoWrite permits startup when the caller already holds the exclusive
	// per-repo write lock (via BeginRepoWriteActivityWithHandoff) and transfers lock
	// ownership to this background task's OnComplete callback (e.g. non-isolated live-tree review_code).
	AllowDuringRepoWrite bool
	// ReadOnly marks the background task as explicitly read-only (e.g. an isolated
	// worktree code review backed by a downgraded non-exclusive repo read slot).
	// Read-only background tasks do not block concurrent repo writes and are not
	// rejected by concurrent repo writes at startup, while still blocking lifecycle & scoped dispatch.
	ReadOnly bool
	// Prepare builds the command and optional customCancel hook.
	// Contract: if cmd was created with exec.CommandContext and the caller wants
	// child-context cancellation bridged to customCancel via os/exec's cmd.Cancel,
	// Prepare must return cmd with a non-nil cmd.Cancel (default from CommandContext,
	// or re-installed if Prepare itself calls ConfigureManagedProcessGroup).
	Prepare      func(taskCtx context.Context) (*exec.Cmd, func(), error)
	Redact       func([]byte) []byte
	RedactMaxLen int
	// WrapOutput optionally wraps the post-redaction output sink (for example to
	// compact streaming JSONL logs). It always sits downstream of Redact.
	WrapOutput    func(dst io.Writer) WriteFlusher
	FormatSummary func([]byte) string
	BeforeReap    func() // optional: invoked before cmd.Wait() prior to kernel reap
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
	repoRoot := strings.TrimSpace(opts.RepoRoot)

	return m.launchBGTask(bgLaunchSpec{
		IDPrefix:         prefix,
		Kind:             kind,
		Project:          opts.Project,
		RepoRoot:         repoRoot,
		WorkDir:          opts.WorkDir,
		CommandLabel:     opts.CommandLabel,
		HeadSHA:          opts.HeadSHA,
		WorkflowGuidance:   opts.WorkflowGuidance,
		WorkflowGuidanceFn: opts.WorkflowGuidanceFn,
		ReadOnly:         opts.ReadOnly,
		Timeout:          opts.Timeout,
		ExtraCheckLocked: func() error {
			if repoRoot == "" {
				return nil
			}
			projectLabel := strings.TrimSpace(opts.Project)
			if projectLabel == "" {
				projectLabel = repoRoot
			}
			if m.activeLifecycle[repoRoot] > 0 {
				return errcode.Newf(errcode.RepoBusy, "cannot start background task for %q while a Dev Container lifecycle operation is in progress", projectLabel)
			}
			if !opts.AllowDuringScopedDispatch && m.activeScopedDispatch[repoRoot] > 0 {
				return errcode.Newf(errcode.RepoBusy, "cannot start background task for %q while a role-scoped subagent dispatch is active", projectLabel)
			}
			//Why: Explicit ReadOnly background tasks (such as async review_code after
			// downgradeToRead()) run in isolated read-only worktrees alongside repo writers;
			// skipping activeRepoWriteErrorLocked prevents a queued writer that acquires the
			// write semaphore right after downgradeToRead() from spuriously rejecting startup.
			// Callers with AllowDuringRepoWrite already own the exclusive repo write lock and
			// hand it off to this task's OnComplete, so they must not self-reject either.
			if !opts.ReadOnly && !opts.AllowDuringRepoWrite {
				if err := m.activeRepoWriteErrorLocked(repoRoot, projectLabel); err != nil {
					return err
				}
			}
			return nil
		},
		Prepare: func(taskCtx context.Context, _, _ string) (*bgPreparedCmd, error) {
			cmd, customCancel, err := opts.Prepare(taskCtx)
			if err != nil {
				return nil, err
			}
			return &bgPreparedCmd{
				Cmd:                cmd,
				RuntimeMode:        opts.RuntimeMode,
				CustomCancel:       customCancel,
				Redact:             opts.Redact,
				RedactMaxLen:       opts.RedactMaxLen,
				UseRedactingWriter: true,
				WrapOutput:         opts.WrapOutput,
				FormatSummary:      opts.FormatSummary,
				BeforeReap:         opts.BeforeReap,
				OnReaped:           opts.OnReaped,
				OnComplete:         opts.OnComplete,
			}, nil
		},
		OnStarted: func(info BGTaskInfo) {
			slog.Debug("started external background task",
				"task_id", info.ID,
				"project", info.Project,
				"runtime_mode", info.RuntimeMode,
				"work_dir", info.WorkDir,
			)
		},
	})
}

package task

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// ErrTaskNotFound is returned when a background task ID does not exist or has been evicted.
var ErrTaskNotFound = errors.New("background task not found")

func (m *Manager) lookupBGTask(id string, authorize func(project string) error) (*bgTask, error) {
	var authInfo func(info BGTaskInfo) error
	if authorize != nil {
		authInfo = func(info BGTaskInfo) error { return authorize(info.Project) }
	}
	return m.lookupBGTaskInfo(id, authInfo)
}

func (m *Manager) lookupBGTaskInfo(id string, authorize func(info BGTaskInfo) error) (*bgTask, error) {
	m.mu.Lock()
	bt, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q (call bg_task with action=\"list\" to inspect active/retained task IDs; completed tasks may have been evicted or expired)", ErrTaskNotFound, id)
	}
	if authorize != nil {
		if err := authorize(bt.snapshot()); err != nil {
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
	return m.PollBGWithOptions(id, offset, maxBytes, WaitBGOptions{Authorize: authorize})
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
	// AuthorizeInfo, when non-nil, supersedes Authorize and receives the full BGTaskInfo
	// snapshot (including OwnerClientID and SharedOutput) before blocking or returning output.
	AuthorizeInfo func(info BGTaskInfo) error
	TailBytes     int          // optional: read last N bytes instead of forward offset pagination
	OutputMode    BGOutputMode // optional: ""/"default" or "summary"/"rendered"
	RawOutput     bool         // optional: preserve raw tail bytes without UTF-8 boundary trimming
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
	mode, err := validateBGReadOptions(offset, opts.TailBytes, opts.OutputMode)
	if err != nil {
		return nil, err
	}
	opts.OutputMode = mode
	authInfo := opts.AuthorizeInfo
	if authInfo == nil && opts.Authorize != nil {
		authInfo = func(info BGTaskInfo) error { return opts.Authorize(info.Project) }
	}
	bt, err := m.lookupBGTaskInfo(id, authInfo)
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
	return m.pollBGTaskWithOptions(bt, offset, maxBytes, opts), nil
}

// KillBG terminates a background task and its entire process group.
func (m *Manager) KillBG(id string) (*BGTaskInfo, error) {
	return m.KillBGAuthorized(id, nil)
}

// KillBGAuthorized atomically resolves task id, authorizes its owning project via authorize
// on that exact task reference, and terminates the task and its process group.
func (m *Manager) KillBGAuthorized(id string, authorize func(project string) error) (*BGTaskInfo, error) {
	var authInfo func(info BGTaskInfo) error
	if authorize != nil {
		authInfo = func(info BGTaskInfo) error { return authorize(info.Project) }
	}
	return m.KillBGAuthorizedInfo(id, authInfo)
}

// KillBGAuthorizedInfo atomically resolves task id, authorizes via authorize on the full
// BGTaskInfo snapshot, and terminates the task (immediately if still queued).
func (m *Manager) KillBGAuthorizedInfo(id string, authorize func(info BGTaskInfo) error) (*BGTaskInfo, error) {
	bt, err := m.lookupBGTaskInfo(id, authorize)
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
	var customCancel func()
	var runCancel context.CancelFunc
	var killRunning bool

	bt.mu.Lock()
	if bt.info.Status == BGStatusQueued {
		now := time.Now()
		bt.killRequested = true
		if bt.killRequestedAt.IsZero() {
			bt.killRequestedAt = now
		}
		bt.info.Status = BGStatusKilled
		bt.info.ExitCode = -1
		fin := now
		bt.info.FinishedAt = &fin
		customCancel = bt.customCancel
		bt.customCancel = nil
		closeDoneOnce(bt)
		bt.mu.Unlock()
		if customCancel != nil {
			customCancel()
		}
		return
	}
	//Why: Once an in-process Run callback has already returned (runCompleted), a late
	// KillBG must not flip its clean completion into BGStatusKilled while finalizing.
	alreadyDone := bt.info.Status != BGStatusRunning || bt.runCompleted
	if !alreadyDone {
		bt.killRequested = true
		if bt.killRequestedAt.IsZero() {
			bt.killRequestedAt = time.Now()
		}
		runCancel = bt.cancel
		customCancel = bt.customCancel
		killRunning = true
	}
	bt.mu.Unlock()

	if killRunning {
		if runCancel != nil {
			runCancel()
		}
		//Why: Background tasks use ConfigureManagedProcessGroup (cmd.Cancel = nil);
		// kill the entire process group (-pid) under bt.mu strictly while !bt.reaped.
		bt.signalKill()
		if customCancel != nil {
			customCancel()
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

func (bt *bgTask) snapshot() BGTaskInfo {
	var total int64
	if bt.buf != nil {
		total = bt.buf.TotalLen()
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	cp := bt.info
	if bt.info.FinishedAt != nil {
		t := *bt.info.FinishedAt
		cp.FinishedAt = &t
	}
	cp.TotalBytes = total
	return cp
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
	var authInfo func(info BGTaskInfo) error
	if authorize != nil {
		authInfo = func(info BGTaskInfo) error { return authorize(info.Project) }
	}
	return m.TailBGAuthorizedInfo(id, maxBytes, authInfo)
}

// TailBGAuthorizedInfo atomically resolves task id and authorizes via authorize on the
// full BGTaskInfo snapshot BEFORE reading or copying any task output.
func (m *Manager) TailBGAuthorizedInfo(id string, maxBytes int, authorize func(info BGTaskInfo) error) (*PollResult, error) {
	if maxBytes <= 0 {
		maxBytes = 32768
	}
	m.mu.Lock()
	bt, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrTaskNotFound, id)
	}
	if authorize != nil {
		if err := authorize(bt.snapshot()); err != nil {
			return nil, err
		}
	}
	tail, total, truncated := bt.buf.TailWithTotal(maxBytes)
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	snap := bt.snapshot()
	snap.TotalBytes = total
	return &PollResult{
		Task:       snap,
		Output:     security.CleanTerminalOutput(string(tail)),
		NextOffset: total,
		TotalBytes: total,
		Truncated:  truncated,
	}, nil
}

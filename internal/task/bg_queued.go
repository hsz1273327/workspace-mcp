package task

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const defaultMaxQueuedBGTasks = 32

// ErrTaskNotQueued is returned when an operation requires a task to be in BGStatusQueued.
var ErrTaskNotQueued = errors.New("background task is not queued")

// QueuedBGSpec configures a background task registered in BGStatusQueued before execution.
type QueuedBGSpec struct {
	IDPrefix       string
	Kind           BGTaskKind
	Project        string
	RepoRoot       string
	WorkDir        string
	CommandLabel   string
	OwnerClientID  string
	SharedOutput   bool
	ReadOnly       bool
	MaxQueueDepth  int // optional queue-depth cap; <= 0 uses defaultMaxQueuedBGTasks
	NotifyOverride *bool
	OnCancel       func()
}

// closeDoneOnce closes bt.doneCh safely without panicking on repeated terminalization.
// Caller must hold bt.mu.
func closeDoneOnce(bt *bgTask) {
	if bt == nil || bt.doneCh == nil {
		return
	}
	select {
	case <-bt.doneCh:
	default:
		close(bt.doneCh)
	}
}

// terminalizeQueuedBGTask atomically claims a queued task for finalization, runs its
// OnCancel cleanup outside bt.mu, and only then publishes the terminal status, FinishedAt,
// and closes doneCh. This upholds the cleanup-before-publish invariant so WaitBG/KillBG
// waiters never observe a terminal task before queue/resource cleanup has completed.
func (m *Manager) terminalizeQueuedBGTask(bt *bgTask, status BGStatus, exitCode int, summary string, markKill bool) bool {
	if bt == nil {
		return false
	}
	if !isTerminalBGStatus(status) {
		status = BGStatusFailed
	}
	var customCancel func()
	bt.mu.Lock()
	if bt.info.Status != BGStatusQueued || bt.queuedFinalizing {
		bt.mu.Unlock()
		return false
	}
	bt.queuedFinalizing = true
	if markKill {
		bt.killRequested = true
		if bt.killRequestedAt.IsZero() {
			bt.killRequestedAt = time.Now()
		}
	}
	customCancel = bt.customCancel
	bt.customCancel = nil
	//Why: Track claimed queued finalizations in queuedFinalizeWG so Drain waits for
	// any concurrent KillBG/Cancel/Fail OnCancel cleanup even if CancelActiveRuns
	// did not win the claim on this task.
	if m != nil {
		m.queuedFinalizeWG.Add(1)
	}
	bt.mu.Unlock()

	if m != nil {
		defer m.queuedFinalizeWG.Done()
	}
	if customCancel != nil {
		customCancel()
	}

	now := time.Now()
	bt.mu.Lock()
	if summary != "" && bt.buf != nil {
		_, _ = bt.buf.Write([]byte(summary))
	}
	bt.info.Status = status
	bt.info.ExitCode = exitCode
	bt.info.FinishedAt = &now
	closeDoneOnce(bt)
	bt.mu.Unlock()
	return true
}

// EnqueueBGTask atomically checks the queue-depth limit and inserts a task in BGStatusQueued
// without consuming a running max_bg_tasks slot or holding repo locks while waiting.
// If the caller later hits a downstream queue_full error, it must call FailQueuedBGTask or
// CancelQueuedBGTask to release the queued entry cleanly.
func (m *Manager) EnqueueBGTask(spec QueuedBGSpec) (*BGTaskInfo, error) {
	if m == nil {
		return nil, errors.New("task manager is nil")
	}
	prefix := strings.TrimSpace(spec.IDPrefix)
	if prefix == "" {
		prefix = "bg"
	}
	maxQueue := spec.MaxQueueDepth
	if maxQueue <= 0 {
		maxQueue = defaultMaxQueuedBGTasks
	}
	id := fmt.Sprintf("%s-%d", prefix, m.seq.Add(1))
	now := time.Now()

	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errors.New("task manager is shutting down")
	}
	queued := 0
	for _, t := range m.tasks {
		t.mu.Lock()
		if t.info.Status == BGStatusQueued && !t.queuedFinalizing {
			queued++
		}
		t.mu.Unlock()
	}
	if queued >= maxQueue {
		m.mu.Unlock()
		return nil, fmt.Errorf("maximum queued background tasks (%d) reached", maxQueue)
	}
	bt := &bgTask{
		info: BGTaskInfo{
			ID:            id,
			Kind:          spec.Kind,
			Project:       strings.TrimSpace(spec.Project),
			OwnerClientID: strings.TrimSpace(spec.OwnerClientID),
			SharedOutput:  spec.SharedOutput,
			WorkDir:       spec.WorkDir,
			Command:       spec.CommandLabel,
			Status:        BGStatusQueued,
			StartedAt:     now,
		},
		repoRoot:       strings.TrimSpace(spec.RepoRoot),
		readOnly:       spec.ReadOnly,
		buf:            newLockedBuffer(maxBGMemoryBytes, nil),
		doneCh:         make(chan struct{}),
		customCancel:   spec.OnCancel,
		notifyOverride: spec.NotifyOverride,
	}
	m.tasks[id] = bt
	m.mu.Unlock()

	snap := bt.snapshot()
	return &snap, nil
}

// StartQueuedBGTask atomically acquires a running max_bg_tasks slot and transitions a
// queued task into BGStatusRunning. If the task was already canceled/killed, finalizing,
// the manager is shutting down, or running capacity is full, an error is returned and the
// caller must abort without spawning a child process.
func (m *Manager) StartQueuedBGTask(id string, cancel context.CancelFunc, customCancel func()) (*BGTaskInfo, error) {
	if m == nil {
		return nil, errors.New("task manager is nil")
	}
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errors.New("task manager is shutting down")
	}
	bt, ok := m.tasks[id]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %q", ErrTaskNotFound, id)
	}
	running := 0
	for _, t := range m.tasks {
		if t == bt {
			continue
		}
		t.mu.Lock()
		if t.info.Status == BGStatusRunning {
			running++
		}
		t.mu.Unlock()
	}
	bt.mu.Lock()
	if bt.info.Status != BGStatusQueued || bt.killRequested || bt.queuedFinalizing {
		status := bt.info.Status
		bt.mu.Unlock()
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %q has status %s", ErrTaskNotQueued, id, status)
	}
	if m.limits.MaxBGTasks > 0 && running+m.pendingBG >= m.limits.MaxBGTasks {
		bt.mu.Unlock()
		m.mu.Unlock()
		return nil, fmt.Errorf("maximum concurrent background tasks (%d) reached", m.limits.MaxBGTasks)
	}
	//Why: Re-validate per-repo mutual exclusion atomically under m.mu before upgrading
	// BGStatusQueued -> BGStatusRunning so queued tasks never violate active lifecycle,
	// scoped-dispatch, or repo-write locks. Once BGStatusRunning is published under m.mu,
	// all repo gates observe this running task symmetrically.
	if bt.repoRoot != "" {
		if m.activeLifecycle[bt.repoRoot] > 0 {
			bt.mu.Unlock()
			m.mu.Unlock()
			return nil, fmt.Errorf("cannot start queued task while Dev Container lifecycle operation is active for %q", bt.repoRoot)
		}
		if m.activeScopedDispatch[bt.repoRoot] > 0 {
			bt.mu.Unlock()
			m.mu.Unlock()
			return nil, fmt.Errorf("cannot start queued task while a role-scoped subagent dispatch is active for %q", bt.repoRoot)
		}
		if !bt.readOnly {
			if m.activeGitWrite[bt.repoRoot] != "" || m.activeSyncGitWrite[bt.repoRoot] > 0 {
				bt.mu.Unlock()
				m.mu.Unlock()
				return nil, fmt.Errorf("cannot start queued task while a repository write operation is active for %q", bt.repoRoot)
			}
		}
	}
	bt.info.Status = BGStatusRunning
	bt.info.StartedAt = time.Now()
	bt.cancel = cancel
	bt.customCancel = customCancel
	bt.mu.Unlock()
	m.mu.Unlock()

	snap := bt.snapshot()
	return &snap, nil
}

// FailQueuedBGTask atomically terminalizes a queued task (e.g. on queue_full rollback
// before execution starts), running OnCancel before publishing terminal state.
func (m *Manager) FailQueuedBGTask(id string, status BGStatus, exitCode int, summary string) (*BGTaskInfo, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	bt, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	if !m.terminalizeQueuedBGTask(bt, status, exitCode, summary, false) {
		return nil, false
	}
	snap := bt.snapshot()
	return &snap, true
}

// CancelQueuedBGTask atomically cancels a task still in BGStatusQueued, running OnCancel
// before transitioning it directly to BGStatusKilled without spawning any process.
func (m *Manager) CancelQueuedBGTask(id string) (*BGTaskInfo, error) {
	if m == nil {
		return nil, errors.New("task manager is nil")
	}
	m.mu.Lock()
	bt, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrTaskNotFound, id)
	}
	if !m.terminalizeQueuedBGTask(bt, BGStatusKilled, -1, "", true) {
		snap := bt.snapshot()
		return nil, fmt.Errorf("%w: %q has status %s", ErrTaskNotQueued, id, snap.Status)
	}
	snap := bt.snapshot()
	return &snap, nil
}

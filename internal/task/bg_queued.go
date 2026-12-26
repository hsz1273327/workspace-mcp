package task

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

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

// EnqueueBGTask atomically reserves a max_bg_tasks slot and inserts a task in BGStatusQueued
// without spawning a child process. If the caller later hits a downstream queue_full error,
// it must call FailQueuedBGTask or CancelQueuedBGTask to release the slot cleanly.
func (m *Manager) EnqueueBGTask(spec QueuedBGSpec) (*BGTaskInfo, error) {
	if m == nil {
		return nil, errors.New("task manager is nil")
	}
	prefix := strings.TrimSpace(spec.IDPrefix)
	if prefix == "" {
		prefix = "bg"
	}
	id := fmt.Sprintf("%s-%d", prefix, m.seq.Add(1))
	now := time.Now()

	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errors.New("task manager is shutting down")
	}
	active := 0
	for _, t := range m.tasks {
		t.mu.Lock()
		if isActiveBGStatus(t.info.Status) {
			active++
		}
		t.mu.Unlock()
	}
	if m.limits.MaxBGTasks > 0 && active+m.pendingBG >= m.limits.MaxBGTasks {
		m.mu.Unlock()
		return nil, fmt.Errorf("maximum concurrent background tasks (%d) reached", m.limits.MaxBGTasks)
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

// StartQueuedBGTask atomically transitions a queued task into BGStatusRunning.
// If the task was already canceled/killed or the manager is shutting down, an error is
// returned and the caller must abort without spawning a child process.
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
	bt.mu.Lock()
	if bt.info.Status != BGStatusQueued || bt.killRequested {
		status := bt.info.Status
		bt.mu.Unlock()
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %q has status %s", ErrTaskNotQueued, id, status)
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
// before execution starts), releasing its concurrency slot immediately.
func (m *Manager) FailQueuedBGTask(id string, status BGStatus, exitCode int, summary string) (*BGTaskInfo, bool) {
	if m == nil {
		return nil, false
	}
	if !isTerminalBGStatus(status) {
		status = BGStatusFailed
	}
	m.mu.Lock()
	bt, ok := m.tasks[id]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	var customCancel func()
	bt.mu.Lock()
	if bt.info.Status != BGStatusQueued {
		bt.mu.Unlock()
		return nil, false
	}
	now := time.Now()
	bt.info.Status = status
	bt.info.ExitCode = exitCode
	bt.info.FinishedAt = &now
	customCancel = bt.customCancel
	bt.customCancel = nil
	if summary != "" && bt.buf != nil {
		_, _ = bt.buf.Write([]byte(summary))
	}
	closeDoneOnce(bt)
	bt.mu.Unlock()

	if customCancel != nil {
		customCancel()
	}
	snap := bt.snapshot()
	return &snap, true
}

// CancelQueuedBGTask atomically cancels a task still in BGStatusQueued, transitioning it
// directly to BGStatusKilled without spawning any process.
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
	var customCancel func()
	bt.mu.Lock()
	if bt.info.Status != BGStatusQueued {
		status := bt.info.Status
		bt.mu.Unlock()
		return nil, fmt.Errorf("%w: %q has status %s", ErrTaskNotQueued, id, status)
	}
	now := time.Now()
	bt.killRequested = true
	bt.killRequestedAt = now
	bt.info.Status = BGStatusKilled
	bt.info.ExitCode = -1
	bt.info.FinishedAt = &now
	customCancel = bt.customCancel
	bt.customCancel = nil
	closeDoneOnce(bt)
	bt.mu.Unlock()

	if customCancel != nil {
		customCancel()
	}
	snap := bt.snapshot()
	return &snap, nil
}

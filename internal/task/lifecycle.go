package task

import (
	"context"
	"sync"
	"time"
)

// drainCounter tracks active work items with a sync.WaitGroup-compatible API while
// supporting context-aware WaitContext without spawning waiter goroutines that leak
// when a drain deadline expires.
type drainCounter struct {
	mu     sync.Mutex
	count  int
	zeroCh chan struct{}
}

func (c *drainCounter) Add(delta int) {
	c.mu.Lock()
	c.count += delta
	if c.count < 0 {
		c.mu.Unlock()
		panic("task: negative drainCounter")
	}
	if c.count == 0 && c.zeroCh != nil {
		close(c.zeroCh)
		c.zeroCh = nil
	}
	c.mu.Unlock()
}

func (c *drainCounter) Done() {
	c.Add(-1)
}

func (c *drainCounter) Wait() {
	c.mu.Lock()
	if c.count == 0 {
		c.mu.Unlock()
		return
	}
	ch := c.zeroCh
	if ch == nil {
		ch = make(chan struct{})
		c.zeroCh = ch
	}
	c.mu.Unlock()
	<-ch
}

func (c *drainCounter) WaitContext(ctx context.Context) bool {
	c.mu.Lock()
	if c.count == 0 {
		c.mu.Unlock()
		return true
	}
	ch := c.zeroCh
	if ch == nil {
		ch = make(chan struct{})
		c.zeroCh = ch
	}
	c.mu.Unlock()
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		//Why: Re-check ch non-blockingly so a simultaneous completion and deadline
		// expiry does not falsely report an incomplete drain.
		select {
		case <-ch:
			return true
		default:
			return false
		}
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

// BeginShutdown atomically seals Manager against new synchronous and background tasks
// without canceling already-running tasks yet (Phase 1 of the 4-phase shutdown protocol).
func (m *Manager) BeginShutdown() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.shuttingDown = true
	m.mu.Unlock()
}

// CancelActiveRuns transitions Manager into shutting-down state and cancels in-flight
// synchronous commands and pending background task Prepare contexts without waiting
// for process drain. Running background tasks are marked killRequested before any
// cancellation signal fires so watchBGTask classifies them as BGStatusKilled.
func (m *Manager) CancelActiveRuns() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.shuttingDown = true
	//Why: Mark running background tasks as killRequested before canceling shutdownCtx so
	// watchBGTask classifies shutdown-driven termination as BGStatusKilled rather than BGStatusFailed.
	var queuedCancels []func()
	now := time.Now()
	for _, bt := range m.tasks {
		bt.mu.Lock()
		switch bt.info.Status {
		case BGStatusRunning:
			bt.killRequested = true
		case BGStatusQueued:
			//Why: Queued tasks have no running child process; immediately terminalize them
			// to BGStatusKilled and close doneCh so shutdown never stalls waiting on a worker.
			bt.killRequested = true
			bt.killRequestedAt = now
			bt.info.Status = BGStatusKilled
			bt.info.ExitCode = -1
			fin := now
			bt.info.FinishedAt = &fin
			if bt.customCancel != nil {
				queuedCancels = append(queuedCancels, bt.customCancel)
				bt.customCancel = nil
			}
			closeDoneOnce(bt)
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
	for _, cancelFn := range queuedCancels {
		cancelFn()
	}
}

// Drain seals the manager, cancels all active runs, concurrently signals every running
// background task, and waits for syncWG, pendingBGWG, bgWG (including OnComplete hooks),
// and each running task's doneCh within ctx, followed by a bounded notification drain.
// It returns true only if all active sync, pending BG, and running BG tasks drained before
// ctx expired. Manager never closes externally injected ControlCredentials; the caller
// (e.g. cmd/workspace-mcp's 4-phase shutdown orchestrator) owns shared resource teardown.
func (m *Manager) Drain(ctx context.Context) bool {
	if m == nil {
		return true
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.CancelActiveRuns()

	m.mu.Lock()
	runningTasks := make([]*bgTask, 0, len(m.tasks))
	for _, bt := range m.tasks {
		bt.mu.Lock()
		running := bt.info.Status == BGStatusRunning
		bt.mu.Unlock()
		if running {
			runningTasks = append(runningTasks, bt)
		}
	}
	m.mu.Unlock()

	//Why: Signal every running background task up front and then wait via context-aware
	// drainCounter.WaitContext / select on bt.doneCh directly so Drain never spawns
	// orphaned WaitGroup waiter goroutines when ctx expires.
	for _, bt := range runningTasks {
		m.signalKillBGTask(bt)
	}

	drained := m.syncWG.WaitContext(ctx) &&
		m.pendingBGWG.WaitContext(ctx) &&
		m.bgWG.WaitContext(ctx)
	if drained {
		for _, bt := range runningTasks {
			select {
			case <-bt.doneCh:
			case <-ctx.Done():
				select {
				case <-bt.doneCh:
				default:
					drained = false
				}
			}
			if !drained {
				break
			}
		}
	}

	//Why: Strictly honor ctx's deadline when waiting for in-flight notification goroutines
	// without spawning a leaky Wait() goroutine if the 3s or ctx deadline expires.
	if ctx.Err() == nil {
		notifyCtx, notifyCancel := context.WithTimeout(ctx, 3*time.Second)
		defer notifyCancel()
		_ = m.notifyWG.WaitContext(notifyCtx)
	}

	return drained
}

// Shutdown terminates all running background and in-flight synchronous tasks cleanly
// within the default 4s drain window and waits briefly for in-flight notifications.
// This convenience helper intentionally uses a shorter 4s timeout for direct/test
// callers; production server shutdown should call Drain(ctx) with a longer budget
// (e.g. ShutdownOrchestrator's 30s default) so slow OnComplete hooks finish cleanly.
// It does not close externally injected ControlCredentials.
func (m *Manager) Shutdown() {
	_ = m.ShutdownWithStatus()
}

// ShutdownWithStatus terminates all running background and in-flight synchronous tasks
// within the default 4s convenience drain window, waits briefly for in-flight notifications,
// and reports whether all running tasks drained cleanly. Production shutdown paths should
// invoke Drain(ctx) with a 30s+ context budget. It never closes externally injected
// ControlCredentials.
func (m *Manager) ShutdownWithStatus() bool {
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer drainCancel()
	return m.Drain(drainCtx)
}

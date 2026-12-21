package task

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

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

	//Why: Waiting directly on bgWG, pendingBGWG, syncWG, and bt.doneCh (rather than
	// KillBG's 3s silent-timeout wrapper) eliminates false-positive drained=true reports
	// when a task or OnComplete hook takes longer than the drain window to finalize.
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
			case <-ctx.Done():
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
	case <-ctx.Done():
		//Why: Re-check killDone non-blockingly so a simultaneous completion and deadline
		// expiry does not falsely report an incomplete drain and retain ephemeral credentials.
		select {
		case <-killDone:
			drained = allTasksDrained.Load()
		default:
		}
	}

	//Why: Strictly honor ctx's deadline when waiting for in-flight notification goroutines
	// so Drain never exceeds the orchestrator's bounded shutdown window.
	if ctx.Err() == nil {
		done := make(chan struct{})
		go func() {
			m.notifyWG.Wait()
			close(done)
		}()
		notifyTimer := time.NewTimer(3 * time.Second)
		defer notifyTimer.Stop()
		select {
		case <-done:
		case <-ctx.Done():
		case <-notifyTimer.C:
		}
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

package task

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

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
	for repoRoot, owner := range m.activeGitWrite {
		if owner != "" {
			active[repoRoot] = struct{}{}
		}
	}
	for repoRoot, count := range m.activeSyncGitWrite {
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
		return nil, false, errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	//Why: Enforce execution.max_sync_tasks and maintain activeSyncTotal parity with
	// acquireSyncActivitySlot so synchronous devcontainer_control calls cannot bypass the cap.
	if m.limits.MaxSyncTasks > 0 && m.activeSyncTotal >= m.limits.MaxSyncTasks {
		m.mu.Unlock()
		return nil, false, errcode.Newf(errcode.QueueFull, "too many concurrent sync tasks (%d/%d)", m.activeSyncTotal, m.limits.MaxSyncTasks)
	}
	if key != "" {
		if m.activeLifecycle[key] > 0 || m.activeSync[key] > 0 || m.activeScopedDispatch[key] > 0 || m.pendingBGRoots[key] > 0 || m.activeGitWrite[key] != "" || m.activeSyncGitWrite[key] > 0 {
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
	m.activeSyncTotal++
	m.syncWG.Add(1)
	m.mu.Unlock()

	var once sync.Once
	release = func() {
		once.Do(func() {
			defer m.syncWG.Done()
			m.mu.Lock()
			if m.activeSyncTotal > 0 {
				m.activeSyncTotal--
			}
			if key != "" {
				m.activeSync[key]--
				if m.activeSync[key] <= 0 {
					delete(m.activeSync, key)
				}
				m.activeLifecycle[key]--
				if m.activeLifecycle[key] <= 0 {
					delete(m.activeLifecycle, key)
				}
			}
			m.mu.Unlock()
		})
	}
	return release, false, nil
}

// TryAcquireSyncSlot atomically acquires a global synchronous execution slot under
// execution.max_sync_tasks and registers it with syncWG so Shutdown Phase 3 Drain
// waits for in-flight sideload HTTP calls (e.g. custom_api_tools) to finish.
func (m *Manager) TryAcquireSyncSlot() (release func(), err error) {
	if m == nil {
		return func() {}, nil
	}
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	//Why: Share the global execution.max_sync_tasks budget with built-in sync operations
	// so sideload HTTP tools cannot starve control-plane concurrency limits.
	if m.limits.MaxSyncTasks > 0 && m.activeSyncTotal >= m.limits.MaxSyncTasks {
		active := m.activeSyncTotal
		limit := m.limits.MaxSyncTasks
		m.mu.Unlock()
		return nil, errcode.Newf(errcode.QueueFull, "too many concurrent sync tasks (%d/%d)", active, limit)
	}
	m.activeSyncTotal++
	m.syncWG.Add(1)
	m.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			defer m.syncWG.Done()
			m.mu.Lock()
			if m.activeSyncTotal > 0 {
				m.activeSyncTotal--
			}
			m.mu.Unlock()
		})
	}, nil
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
// Why: Using a channel-based per-repo semaphore with activeSyncGitWrite publication lets
// HTTP/MCP writers (apply_patch, shared_assets import) abort promptly on ctx cancellation
// while enforcing symmetric mutual exclusion against concurrent RunBash/RunPython/StartBG.
func (m *Manager) BeginRepoWriteActivityContext(ctx context.Context, rawPath string) (func(), error) {
	_, releaseAll, err := m.BeginRepoWriteActivityWithHandoff(ctx, rawPath)
	return releaseAll, err
}

// BeginRepoWriteActivityWithHandoff acquires both the exclusive per-repo write lock
// (publishing activeSyncGitWrite so RunBash/RunPython/StartBG are mutually excluded)
// and a synchronous activity slot (activeSync + syncWG). Calling downgradeToRead
// releases only the exclusive write lock while continuously keeping the non-exclusive
// activity slot held with zero gap; releaseAll releases both idempotently.
func (m *Manager) BeginRepoWriteActivityWithHandoff(ctx context.Context, rawPath string) (downgradeToRead func(), releaseAll func(), err error) {
	if m == nil || m.guard == nil {
		noop := func() {}
		return noop, noop, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	//Why: Fail closed on path resolution or missing project ID instead of silently returning
	// a no-op lock, so repo writers (apply_patch, shared_assets import) can never bypass
	// per-repo serialization or scoped-dispatch mutual exclusion.
	resolved, err := m.guard.Resolve(rawPath)
	if err != nil {
		return nil, nil, fmt.Errorf("begin repo write activity: resolve %q: %w", rawPath, err)
	}
	proj := m.guard.ProjectID(resolved)
	if proj == "" {
		return nil, nil, errcode.Newf(errcode.InvalidParams, "begin repo write activity: path %q is not inside a repository project", rawPath)
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	//Why: Publish activeSyncGitWrite=true so apply_patch, shared_assets import, and
	// review worktree prep enforce symmetric mutual exclusion with RunBash/RunPython/StartBG.
	releaseLock, err := m.acquireSyncGitWriteLock(ctx, repoRoot, proj, true)
	if err != nil {
		return nil, nil, fmt.Errorf("begin repo write activity for %q: %w", proj, err)
	}
	if err := m.acquireSyncActivitySlot(repoRoot, "", false, false, false); err != nil {
		releaseLock()
		return nil, nil, err
	}
	var (
		lockOnce, syncOnce sync.Once
		downgraded         bool
		releasedAll        bool
	)
	downgradeToRead = func() {
		lockOnce.Do(func() {
			//Why: Register activeRepoRead BEFORE releasing the write lock so
			// activeSync remains continuously accounted for with zero gap.
			m.mu.Lock()
			if !releasedAll {
				if m.activeRepoRead == nil {
					m.activeRepoRead = make(map[string]int)
				}
				m.activeRepoRead[repoRoot]++
				downgraded = true
			}
			m.mu.Unlock()
			releaseLock()
		})
	}
	releaseAll = func() {
		syncOnce.Do(func() {
			//Why: Decrement activeSync and activeRepoRead atomically inside one m.mu
			// critical section so concurrent writers never observe a transient window
			// where activeSync > activeRepoRead + activeSyncGitWrite.
			m.mu.Lock()
			releasedAll = true
			decRead := downgraded
			downgraded = false
			m.releaseSyncActivityLocked(repoRoot, decRead)
			m.mu.Unlock()
			m.finishSyncActivityRelease(repoRoot)
		})
		lockOnce.Do(releaseLock)
	}
	return downgradeToRead, releaseAll, nil
}

// BeginRepoReadActivity registers a non-exclusive synchronous activity slot for the
// repository containing rawPath without holding the per-repo exclusive write mutex.
// Why: Long-running read-only code reviews (up to 30m) must still block conflicting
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
		return nil, errcode.Newf(errcode.InvalidParams, "begin repo read activity: path %q is not inside a repository project", rawPath)
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	if err := m.acquireSyncActivitySlot(repoRoot, proj, false, true, true); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.releaseSyncActivityLocked(repoRoot, true)
			m.mu.Unlock()
			m.finishSyncActivityRelease(repoRoot)
		})
	}, nil
}

// BeginScopedDispatch acquires exclusive write-scope coordination for repoRoot so
// concurrent mutations (apply_patch, run_bash, start_bg, or another scoped dispatch)
// cannot race with role-policy workspace snapshots and rollbacks.
func (m *Manager) BeginScopedDispatch(repoRoot string) (func(), error) {
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	if repoRoot != "" {
		if m.activeLifecycle[repoRoot] > 0 {
			m.mu.Unlock()
			return nil, errcode.Newf(errcode.RepoBusy, "cannot start role-scoped dispatch while a Dev Container lifecycle operation is in progress for %q", repoRoot)
		}
		if m.activeScopedDispatch[repoRoot] > 0 {
			m.mu.Unlock()
			return nil, errcode.Newf(errcode.RepoBusy, "another role-scoped subagent dispatch is already active for %q; wait for it to finish before starting another", repoRoot)
		}
		if m.activeSync[repoRoot] > 0 || m.pendingBGRoots[repoRoot] > 0 {
			m.mu.Unlock()
			return nil, errcode.Newf(errcode.RepoBusy, "cannot start role-scoped dispatch while commands are actively running in %q", repoRoot)
		}
		if err := m.activeRepoWriteErrorLocked(repoRoot, repoRoot); err != nil {
			m.mu.Unlock()
			return nil, err
		}
		for _, bt := range m.tasks {
			bt.mu.Lock()
			status := bt.info.Status
			repo := bt.repoRoot
			bt.mu.Unlock()
			if status == BGStatusRunning && repo == repoRoot {
				m.mu.Unlock()
				return nil, errcode.Newf(errcode.RepoBusy, "cannot start role-scoped dispatch while background tasks are actively running in %q", repoRoot)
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
	return m.beginSyncActivityChecked(repoRoot, "", allowDuringScopedDispatch, false)
}

func (m *Manager) acquireSyncActivitySlot(repoRoot, project string, allowDuringScopedDispatch, rejectActiveGitWrite, markRepoRead bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shuttingDown {
		return errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	if repoRoot != "" && m.activeLifecycle[repoRoot] > 0 {
		return errcode.Newf(errcode.RepoBusy, "cannot execute command while a Dev Container lifecycle operation is in progress for %q", repoRoot)
	}
	if !allowDuringScopedDispatch && repoRoot != "" && m.activeScopedDispatch[repoRoot] > 0 {
		return errcode.Newf(errcode.RepoBusy, "cannot execute command while a role-scoped subagent dispatch is active for %q", repoRoot)
	}
	if rejectActiveGitWrite && repoRoot != "" {
		if err := m.activeRepoWriteErrorLocked(repoRoot, project); err != nil {
			return err
		}
	}
	//Why: Enforce a hard global concurrency cap on in-flight synchronous executions
	// atomically under m.mu to bound child processes and per-command 4 MiB output buffers.
	if m.limits.MaxSyncTasks > 0 && m.activeSyncTotal >= m.limits.MaxSyncTasks {
		return errcode.Newf(errcode.QueueFull, "maximum concurrent synchronous tasks (%d) reached", m.limits.MaxSyncTasks)
	}
	if m.activeSync == nil {
		m.activeSync = make(map[string]int)
	}
	m.activeSyncTotal++
	if repoRoot != "" {
		m.activeSync[repoRoot]++
		if markRepoRead {
			if m.activeRepoRead == nil {
				m.activeRepoRead = make(map[string]int)
			}
			m.activeRepoRead[repoRoot]++
		}
	}
	m.syncWG.Add(1)
	return nil
}

// releaseSyncActivityLocked decrements activeSync (and optionally activeRepoRead)
// atomically while the caller holds m.mu.
func (m *Manager) releaseSyncActivityLocked(repoRoot string, decRepoRead bool) {
	if m.activeSyncTotal > 0 {
		m.activeSyncTotal--
	}
	if repoRoot == "" {
		return
	}
	m.activeSync[repoRoot]--
	if m.activeSync[repoRoot] <= 0 {
		delete(m.activeSync, repoRoot)
	}
	if decRepoRead {
		m.activeRepoRead[repoRoot]--
		if m.activeRepoRead[repoRoot] <= 0 {
			delete(m.activeRepoRead, repoRoot)
		}
	}
}

func (m *Manager) finishSyncActivityRelease(repoRoot string) {
	defer m.syncWG.Done()
	if repoRoot != "" && m.router != nil {
		m.router.TouchDevContainerIfTracked(repoRoot)
	}
}

func (m *Manager) beginSyncActivityChecked(repoRoot, project string, allowDuringScopedDispatch, rejectActiveGitWrite bool) (func(), error) {
	if err := m.acquireSyncActivitySlot(repoRoot, project, allowDuringScopedDispatch, rejectActiveGitWrite, false); err != nil {
		return nil, err
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			m.mu.Lock()
			m.releaseSyncActivityLocked(repoRoot, false)
			m.mu.Unlock()
			m.finishSyncActivityRelease(repoRoot)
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

func (m *Manager) acquireImplicitLifecycle(repoRoot string, ownSyncCount, ownPendingBGCount int, exemptBGTaskID string) (func(), error) {
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	if m.activeLifecycle[repoRoot] > 0 {
		m.mu.Unlock()
		return nil, errcode.Newf(errcode.RepoBusy, "cannot start Dev Container for %q while another lifecycle operation is in progress", repoRoot)
	}
	effectivePending := m.pendingBGRoots[repoRoot]
	if exemptBGTaskID != "" && m.pendingBGTaskRoots[exemptBGTaskID] == repoRoot && effectivePending > 0 {
		effectivePending--
	}
	if m.activeSync[repoRoot] > ownSyncCount || effectivePending > ownPendingBGCount {
		m.mu.Unlock()
		return nil, errcode.Newf(errcode.RepoBusy, "cannot implicitly start Dev Container for %q while other commands are active on the repository; wait for active commands to finish or call devcontainer_control(action=\"up\")", repoRoot)
	}
	if existing := m.activeGitWrite[repoRoot]; existing != "" && existing != exemptBGTaskID {
		m.mu.Unlock()
		return nil, formatActiveGitWriteError(existing, repoRoot)
	}
	if m.activeSyncGitWrite[repoRoot] > 0 {
		m.mu.Unlock()
		return nil, errcode.Newf(errcode.RepoBusy, "another repository write operation is already in progress for %q", repoRoot)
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
			return nil, errcode.Newf(errcode.RepoBusy, "cannot implicitly start Dev Container for %q while background tasks are running on the repository", repoRoot)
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

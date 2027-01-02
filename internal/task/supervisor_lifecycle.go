package task

import (
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// reserveDevContainerLifecycleBGSlot atomically checks that no sync, BG, or lifecycle
// operation is active on repoRoot, reserves a BG slot, and marks repoRoot as undergoing
// a Dev Container lifecycle operation until either release() (on startup failure) or
// releaseLifecycle() (on task completion/abort) is called.
func (m *Manager) reserveDevContainerLifecycleBGSlot(repoRoot, project, act string) (commit func(id string, bt *bgTask) error, release func(), releaseLifecycle func(), err error) {
	trimmedRoot := strings.TrimSpace(repoRoot)
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, nil, nil, errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	if trimmedRoot != "" {
		if m.activeLifecycle[trimmedRoot] > 0 || m.activeSync[trimmedRoot] > 0 || m.activeScopedDispatch[trimmedRoot] > 0 || m.pendingBGRoots[trimmedRoot] > 0 || m.activeGitWrite[trimmedRoot] != "" || m.activeSyncGitWrite[trimmedRoot] > 0 {
			m.mu.Unlock()
			return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "cannot %s devcontainer for %q while synchronous, background, or lifecycle tasks are running", act, project)
		}
		for _, t := range m.tasks {
			t.mu.Lock()
			busy := t.info.Status == BGStatusRunning && t.repoRoot == trimmedRoot
			t.mu.Unlock()
			if busy {
				m.mu.Unlock()
				return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "cannot %s devcontainer for %q while synchronous, background, or lifecycle tasks are running", act, project)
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
		return nil, nil, nil, errcode.Newf(errcode.QueueFull, "maximum concurrent background tasks (%d) reached", m.limits.MaxBGTasks)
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
			return errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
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
	if bt.info.RuntimeMode == runtime.ModeDirect && bt.execID != "" {
		procutil.KillTaggedProcesses(taskRunIDEnv, bt.execID, syscall.SIGKILL)
	}
	if bt.customCancel != nil {
		bt.customCancel()
	}
	//Why: Honor the ExternalBGSpec.BeforeReap contract strictly before cmd.Wait()
	// so external guards (e.g. PreparedCommand) suppress raw -pid signaling before reaping.
	if bt.beforeReap != nil {
		bt.beforeReap()
	}
	if bt.cmd != nil && bt.cmd.Process != nil {
		_ = bt.cmd.Wait()
	}
	if bt.info.RuntimeMode == runtime.ModeDirect && bt.execID != "" {
		procutil.KillTaggedProcesses(taskRunIDEnv, bt.execID, syscall.SIGKILL)
	}
	bt.mu.Lock()
	bt.reaped = true
	bt.mu.Unlock()
	if bt.onReaped != nil {
		bt.onReaped()
	}
	//Why: Flush any pending cross-chunk redactingWriter tail and buffered output
	// before closing logFile and firing onComplete so aborted tasks do not drop
	// their final redacted output bytes.
	if bt.flushFn != nil {
		bt.flushFn()
		bt.flushFn = nil
	}
	if bt.buf != nil {
		bt.buf.Flush()
	}
	if bt.logFile != nil {
		_ = bt.logFile.Close()
	}
	if bt.info.LogPath != "" {
		_ = security.RemoveTaskLogNoFollow(bt.info.LogPath)
	}
	if bt.tempDir != "" {
		_ = os.RemoveAll(bt.tempDir)
	}
	if bt.onComplete != nil {
		bt.onComplete(BGStatusKilled)
	}
}

func (m *Manager) composeBGRedactor(callerRedact func([]byte) []byte, callerMaxLen int) (func([]byte) []byte, int) {
	creds := m.controlCredentials()
	maxLen := callerMaxLen
	hasOutputRedact := false
	if m.output != nil {
		if outLen := m.output.MaxRedactValueLen(); outLen > 0 {
			hasOutputRedact = true
			if outLen > maxLen {
				maxLen = outLen
			}
		}
	}
	hasCredsRedact := false
	if creds != nil {
		if credsLen := creds.RedactMaxLen(); credsLen > 0 {
			hasCredsRedact = true
			if credsLen > maxLen {
				maxLen = credsLen
			}
		}
	}
	if callerRedact == nil && !hasOutputRedact && !hasCredsRedact {
		return nil, 0
	}
	//Why: Compose caller-supplied redactors (e.g., subagent API key / bridge token) with
	// Manager's OutputProcessor and ControlCredentials whenever any value-level secret is
	// configured, so external background tasks never bypass global redaction while zero-secret
	// tasks avoid unnecessary streaming overlap buffering.
	return func(b []byte) []byte {
		if callerRedact != nil {
			b = callerRedact(b)
		}
		if hasCredsRedact {
			b = creds.RedactSecrets(b)
		}
		if hasOutputRedact {
			b = m.output.RedactSecrets(b)
		}
		return b
	}, maxLen
}

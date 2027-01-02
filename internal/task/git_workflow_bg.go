package task

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// prepareControlGitExec validates .git/config and remote ownership, constructs SafeGitArgs +
// safe.directory + no-ext-diff arguments, scopes control-plane credentials to the verified
// target host, and returns a non-interactive environment. Both synchronous execControlCLI
// and asynchronous startGitWorkflowBG share this single helper so security invariants never drift.
func (m *Manager) prepareControlGitExec(project, repoRoot, resolvedDir string, args []string, checkRemotes bool) (finalArgs []string, cmdEnv []string, creds *ControlCredentials, err error) {
	if err := security.ValidateRepoGitConfig(resolvedDir); err != nil {
		return nil, nil, nil, wrapErrCode(errcode.PolicyBlocked, "repository git config blocked", err)
	}
	effectiveArgs := make([]string, 0, len(args)+20)
	effectiveArgs = append(effectiveArgs, security.SafeGitArgs(security.IsReadOnlyGitSubcommand(args))...)
	effectiveArgs = append(effectiveArgs, "-c", "safe.directory="+resolvedDir)
	if repoRoot != resolvedDir {
		effectiveArgs = append(effectiveArgs, "-c", "safe.directory="+repoRoot)
	}
	effectiveArgs = append(effectiveArgs, security.InjectNoExtDiff(args)...)

	creds = m.controlCredentials()
	cmdCreds := creds
	var targetHost string
	//Why: Validate configured .git/config remotes for all remote git calls so a tampered
	// origin URL can never redirect control-plane credentials to another repository.
	if checkRemotes {
		if err := validateRepoRemotesMatchProject(resolvedDir, project, creds); err != nil {
			return nil, nil, nil, err
		}
	}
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

	cmdEnv, finalArgs = security.StripAmbientGitRepoEnv(m.output.FilterEnv(os.Environ())), effectiveArgs
	if cmdCreds != nil {
		cmdEnv, finalArgs = cmdCreds.PrepareCommandForHost("git", targetHost, cmdEnv, effectiveArgs)
	}
	cmdEnv = security.SetEnvPairs(cmdEnv, [][2]string{
		{"GIT_PAGER", "cat"},
		{"PAGER", "cat"},
		{"GIT_EDITOR", "false"},
		{"GIT_SEQUENCE_EDITOR", "false"},
		{"EDITOR", "false"},
		{"GIT_TERMINAL_PROMPT", "0"},
	})
	return finalArgs, cmdEnv, creds, nil
}

func formatActiveGitWriteError(existing, project string) error {
	if existing == "pending" {
		return errcode.Newf(errcode.RepoBusy, "a background git operation is starting for %q", project)
	}
	return errcode.Newf(errcode.RepoBusy, "a background git operation (%s) is already in progress for %q", existing, project)
}

func (m *Manager) activeRepoWriteErrorLocked(repoRoot, project string) error {
	if repoRoot == "" {
		return nil
	}
	if existing := m.activeGitWrite[repoRoot]; existing != "" {
		return formatActiveGitWriteError(existing, project)
	}
	if m.activeSyncGitWrite[repoRoot] > 0 {
		return errcode.Newf(errcode.RepoBusy, "another repository write operation is already in progress for %q", project)
	}
	return nil
}

// hasActiveRepoCommandOrBGTaskLocked reports whether any synchronous command,
// pending background launch, or running background task is currently active on repoRoot.
// Caller must hold m.mu.
func (m *Manager) hasActiveRepoCommandOrBGTaskLocked(repoRoot string) bool {
	if repoRoot == "" {
		return false
	}
	//Why: Exclude non-exclusive read-only slots (activeRepoRead, pendingReadOnlyBGRoots)
	// and serialized repo write holders (activeSyncGitWrite) so concurrent writers
	// wait on the per-repo semaphore instead of failing fast against each other or
	// against read-only reviews (including during review Prepare), while active
	// RunBash/RunPython commands and mutating BG launches still trigger mutual exclusion.
	if m.activeSync[repoRoot] > m.activeRepoRead[repoRoot]+m.activeSyncGitWrite[repoRoot] ||
		m.pendingBGRoots[repoRoot] > m.pendingReadOnlyBGRoots[repoRoot] {
		return true
	}
	for _, t := range m.tasks {
		t.mu.Lock()
		//Why: Only tasks explicitly opted in via ReadOnly (e.g. isolated worktree reviews
		// backed by a downgraded read slot) are non-blocking for repo writes; never infer
		// read-only exemption from IDPrefix or Kind alone.
		busy := t.info.Status == BGStatusRunning && t.repoRoot == repoRoot && !t.readOnly
		t.mu.Unlock()
		if busy {
			return true
		}
	}
	return false
}

// acquireSyncGitWriteLock acquires the per-repository write semaphore for a synchronous
// write-gated git_workflow or repo-write action, failing fast if a background git operation is already
// active on repoRoot so callers do not stall behind a long-running fetch/pull/push.
// Why: Both synchronous git_workflow writes and BeginRepoWriteActivityWithHandoff/Context set
// publishSyncGitWrite=true so repo writers (git_workflow, apply_patch, shared_assets import,
// review worktree prep) enforce symmetric mutual exclusion with RunBash/RunPython/StartBG.
// Callers like review_code then call downgradeToRead() to transition atomically to activeRepoRead.
func (m *Manager) acquireSyncGitWriteLock(ctx context.Context, repoRoot, project string, publishSyncGitWrite bool) (func(), error) {
	if repoRoot == "" {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, wrapErrCode(errcode.ExecFailed, "git write lock canceled", err)
	}

	sem := m.repoWriteLock(repoRoot)
	//Why: Check activeGitWrite and attempt a non-blocking semaphore send inside the same
	// m.mu critical section as startGitWorkflowBG so a racing background launch cannot slip
	// between the map check and semaphore acquisition and stall this sync caller behind a
	// long-running fetch/pull/push. When sem is held by another sync writer, increment
	// repoWriteWaiters before releasing m.mu so startGitWorkflowBG cannot jump ahead of
	// queued sync writers if the current holder releases sem.
	m.mu.Lock()
	if existing := m.activeGitWrite[repoRoot]; existing != "" {
		m.mu.Unlock()
		return nil, formatActiveGitWriteError(existing, project)
	}
	//Why: Enforce symmetric mutual exclusion for synchronous git_workflow writes so they
	// cannot mutate .git/ or the working tree while a shell command or background task is active.
	if publishSyncGitWrite && m.hasActiveRepoCommandOrBGTaskLocked(repoRoot) {
		m.mu.Unlock()
		return nil, errcode.Newf(errcode.RepoBusy, "cannot run git write operation while another command or background task is active for %q", project)
	}
	select {
	case sem <- struct{}{}:
		//Why: Re-check ctx.Err() after acquiring sem on the non-blocking fast path so a
		// context canceled between entry and lock acquisition never proceeds into git execution.
		if err := ctx.Err(); err != nil {
			<-sem
			m.mu.Unlock()
			return nil, wrapErrCode(errcode.ExecFailed, "git write lock canceled", err)
		}
		if publishSyncGitWrite {
			if m.activeSyncGitWrite == nil {
				m.activeSyncGitWrite = make(map[string]int)
			}
			m.activeSyncGitWrite[repoRoot]++
		}
		m.mu.Unlock()
		var once sync.Once
		return func() {
			once.Do(func() {
				m.mu.Lock()
				<-sem
				if publishSyncGitWrite {
					m.activeSyncGitWrite[repoRoot]--
					if m.activeSyncGitWrite[repoRoot] <= 0 {
						delete(m.activeSyncGitWrite, repoRoot)
					}
				}
				m.mu.Unlock()
			})
		}, nil
	default:
		if m.repoWriteWaiters == nil {
			m.repoWriteWaiters = make(map[string]int)
		}
		m.repoWriteWaiters[repoRoot]++
		m.mu.Unlock()
	}
	defer func() {
		m.mu.Lock()
		m.repoWriteWaiters[repoRoot]--
		if m.repoWriteWaiters[repoRoot] <= 0 {
			delete(m.repoWriteWaiters, repoRoot)
		}
		m.mu.Unlock()
	}()

	select {
	case sem <- struct{}{}:
		//Why: If ctx was canceled at the same instant sem became writable, Go's select
		// may still pick the send case; re-check ctx.Err() so canceled callers never proceed.
		if err := ctx.Err(); err != nil {
			<-sem
			return nil, wrapErrCode(errcode.ExecFailed, "git write lock canceled", err)
		}
	case <-ctx.Done():
		return nil, wrapErrCode(errcode.ExecFailed, "git write lock canceled", ctx.Err())
	}

	//Why: Re-check activeGitWrite after acquiring sem so a racing background git launch
	// cannot slip in before we hold the semaphore.
	m.mu.Lock()
	if existing := m.activeGitWrite[repoRoot]; existing != "" {
		<-sem
		m.mu.Unlock()
		return nil, formatActiveGitWriteError(existing, project)
	}
	if publishSyncGitWrite && m.hasActiveRepoCommandOrBGTaskLocked(repoRoot) {
		<-sem
		m.mu.Unlock()
		return nil, errcode.Newf(errcode.RepoBusy, "cannot run git write operation while another command or background task is active for %q", project)
	}
	if publishSyncGitWrite {
		if m.activeSyncGitWrite == nil {
			m.activeSyncGitWrite = make(map[string]int)
		}
		m.activeSyncGitWrite[repoRoot]++
	}
	m.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			<-sem
			if publishSyncGitWrite {
				m.activeSyncGitWrite[repoRoot]--
				if m.activeSyncGitWrite[repoRoot] <= 0 {
					delete(m.activeSyncGitWrite, repoRoot)
				}
			}
			m.mu.Unlock()
		})
	}, nil
}

// reserveGitWorkflowBGSlot atomically checks that no lifecycle, scoped dispatch,
// sync command, background task, or other repository write is active on repoRoot,
// acquires the per-repository write semaphore non-blockingly, reserves a BG slot,
// and publishes activeGitWrite[repoRoot] = taskID inside a single m.mu critical
// section so concurrent sync/BG/lifecycle callers cannot race past the write lock.
func (m *Manager) reserveGitWorkflowBGSlot(taskID, repoRoot, project, action string) (commit func(id string, bt *bgTask) error, release func(), releaseWriteLock func(), err error) {
	trimmedRoot := strings.TrimSpace(repoRoot)
	trimmedTaskID := strings.TrimSpace(taskID)
	sem := m.repoWriteLock(trimmedRoot)

	//Why: Perform all repo-busy checks, BG concurrency limit checks, non-blocking
	// semaphore acquisition, pendingBG registration, and activeGitWrite publication
	// under one m.mu lock so neither sync writers (RunBash/RunPython/StartBG) nor
	// DevContainer lifecycle or scoped dispatch can slip in via a TOCTOU window.
	m.mu.Lock()
	if m.shuttingDown {
		m.mu.Unlock()
		return nil, nil, nil, errcode.New(errcode.ServerShuttingDown, "task manager is shutting down")
	}
	if trimmedRoot != "" {
		if m.activeLifecycle[trimmedRoot] > 0 {
			m.mu.Unlock()
			return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "cannot start background git %s while a Dev Container lifecycle operation is in progress for %q", action, project)
		}
		if m.activeScopedDispatch[trimmedRoot] > 0 {
			m.mu.Unlock()
			return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "cannot start background git %s while a role-scoped subagent dispatch is active for %q", action, project)
		}
		if existing := m.activeGitWrite[trimmedRoot]; existing != "" {
			m.mu.Unlock()
			return nil, nil, nil, formatActiveGitWriteError(existing, project)
		}
		if m.activeSyncGitWrite[trimmedRoot] > 0 {
			m.mu.Unlock()
			return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "another repository write operation is already in progress for %q", project)
		}
		if m.repoWriteWaiters[trimmedRoot] > 0 {
			m.mu.Unlock()
			return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "another repository write operation is already in progress for %q", project)
		}
		if m.hasActiveRepoCommandOrBGTaskLocked(trimmedRoot) {
			m.mu.Unlock()
			return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "cannot start background git %s while another command or background task is active for %q", action, project)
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
	select {
	case sem <- struct{}{}:
	default:
		m.mu.Unlock()
		return nil, nil, nil, errcode.Newf(errcode.RepoBusy, "another repository write operation is already in progress for %q", project)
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
		if m.activeGitWrite == nil {
			m.activeGitWrite = make(map[string]string)
		}
		m.activeGitWrite[trimmedRoot] = trimmedTaskID
	}
	m.pendingBGWG.Add(1)
	m.mu.Unlock()

	var pendingWGDone sync.Once
	finishPendingWG := func() { pendingWGDone.Do(func() { m.pendingBGWG.Done() }) }

	var writeLockOnce sync.Once
	releaseWriteLock = func() {
		writeLockOnce.Do(func() {
			//Why: Drain the semaphore and clear activeGitWrite inside one m.mu critical
			// section (the token is guaranteed present) so concurrent observers never see
			// an empty activeGitWrite paired with a still-occupied semaphore.
			m.mu.Lock()
			<-sem
			if trimmedRoot != "" {
				if trimmedTaskID != "" && m.activeGitWrite[trimmedRoot] == trimmedTaskID {
					delete(m.activeGitWrite, trimmedRoot)
				}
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
				if trimmedTaskID != "" {
					delete(m.pendingBGTaskRoots, trimmedTaskID)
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
			releaseWriteLock()
		}
		finishPendingWG()
	}
	commit = func(id string, bt *bgTask) error {
		m.mu.Lock()
		releaseLocked()
		if m.shuttingDown {
			m.mu.Unlock()
			abortUnregisteredBGTask(bt)
			releaseWriteLock()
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
	return commit, release, releaseWriteLock, nil
}

// startGitWorkflowBG launches a background control-plane git fetch, pull, or push under the unified
// launchBGTask supervisor, enforcing per-repository write mutual exclusion, host-scoped
// credentials, SafeGitArgs, origin-only/no-force/--no-rebase guardrails, lifecycle tracking, and log secret redaction.
func (m *Manager) startGitWorkflowBG(action, project, repoRoot, resolvedDir string, args []string, timeout time.Duration) (*GitWorkflowResult, error) {
	var releaseWriteLock func()
	cmdLabel := "git " + strings.Join(args, " ")
	info, err := m.launchBGTask(bgLaunchSpec{
		IDPrefix:     "git",
		Kind:         BGTaskKindGit,
		Project:      project,
		RepoRoot:     repoRoot,
		WorkDir:      resolvedDir,
		CommandLabel: cmdLabel,
		Timeout:      timeout,
		Reserve: func(id string) (func(id string, bt *bgTask) error, func(), error) {
			commit, releaseSlot, releaseGitWrite, rErr := m.reserveGitWorkflowBGSlot(id, repoRoot, project, action)
			if rErr != nil {
				return nil, nil, rErr
			}
			releaseWriteLock = releaseGitWrite
			return commit, releaseSlot, nil
		},
		Prepare: func(taskCtx context.Context, _, _ string) (*bgPreparedCmd, error) {
			finalArgs, cmdEnv, creds, pErr := m.prepareControlGitExec(project, repoRoot, resolvedDir, args, true)
			if pErr != nil {
				return nil, pErr
			}
			//Why: Keep cmd.ctx nil so configureBGCommandIO/watchBGTask owns cancellation without Go's watchCtx + WaitDelay bypass.
			cmd := exec.Command("git", finalArgs...)
			cmd.Dir = resolvedDir
			cmd.Env = cmdEnv

			var redactMaxLen int
			var redactFn func([]byte) []byte
			if creds != nil {
				redactMaxLen = creds.RedactMaxLen()
				redactFn = creds.RedactSecrets
			}
			if m.output != nil {
				if outMax := m.output.MaxRedactValueLen(); outMax > redactMaxLen {
					redactMaxLen = outMax
				}
				redactFn = func(b []byte) []byte {
					return m.output.RedactSecrets(creds.RedactSecrets(b))
				}
			}

			return &bgPreparedCmd{
				Cmd:          cmd,
				RuntimeMode:  runtime.ModeDirect,
				Redact:       redactFn,
				RedactMaxLen: redactMaxLen,
				OnComplete: func(_ BGStatus) {
					if releaseWriteLock != nil {
						releaseWriteLock()
					}
				},
				OnStartError: func(_ *exec.Cmd, startErr error) error {
					if errors.Is(startErr, exec.ErrNotFound) {
						missing := missingToolName(startErr, "git")
						missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, startErr)
						m.NotifyMissingTool("git_workflow", resolvedDir, missing, missingErr)
						return missingErr
					}
					return wrapErrCode(errcode.ExecFailed, "start background git failed", fmt.Errorf("start background git %s: %w", action, startErr))
				},
			}, nil
		},
		OnStarted: func(info BGTaskInfo) {
			slog.Debug("started background git workflow task",
				"task_id", info.ID,
				"project", project,
				"action", action,
				"work_dir", resolvedDir,
			)
		},
	})
	if err != nil {
		return nil, err
	}

	return &GitWorkflowResult{
		Action:      action,
		Project:     project,
		TaskID:      info.ID,
		Background:  true,
		Status:      string(BGStatusRunning),
		ExitCode:    -1,
		LogPath:     info.LogPath,
		RuntimeMode: runtime.ModeDirect,
	}, nil
}

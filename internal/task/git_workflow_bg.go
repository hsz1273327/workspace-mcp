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

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// prepareControlGitExec validates .git/config and remote ownership, constructs SafeGitArgs +
// safe.directory + no-ext-diff arguments, scopes control-plane credentials to the verified
// target host, and returns a non-interactive environment. Both synchronous execControlCLI
// and asynchronous startGitWorkflowBG share this single helper so security invariants never drift.
func (m *Manager) prepareControlGitExec(project, repoRoot, resolvedDir string, args []string, checkRemotes bool) (finalArgs []string, cmdEnv []string, creds *ControlCredentials, err error) {
	if err := security.ValidateRepoGitConfig(resolvedDir); err != nil {
		return nil, nil, nil, err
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

	cmdEnv, finalArgs = m.output.FilterEnv(os.Environ()), effectiveArgs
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
		return fmt.Errorf("a background git operation is starting for %q", project)
	}
	return fmt.Errorf("a background git operation (%s) is already in progress for %q", existing, project)
}

// acquireSyncGitWriteLock acquires the per-repository write semaphore for a synchronous
// write-gated git_workflow or repo-write action, failing fast if a background git operation is already
// active on repoRoot so callers do not stall behind a long-running fetch/pull.
func (m *Manager) acquireSyncGitWriteLock(ctx context.Context, repoRoot, project string) (func(), error) {
	if repoRoot == "" {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sem := m.repoWriteLock(repoRoot)
	//Why: Check activeGitWrite and attempt a non-blocking semaphore send inside the same
	// m.mu critical section as startGitWorkflowBG so a racing background launch cannot slip
	// between the map check and semaphore acquisition and stall this sync caller behind a
	// long-running fetch/pull. When sem is held by another sync writer, increment
	// repoWriteWaiters before releasing m.mu so startGitWorkflowBG cannot jump ahead of
	// queued sync writers if the current holder releases sem.
	m.mu.Lock()
	if existing := m.activeGitWrite[repoRoot]; existing != "" {
		m.mu.Unlock()
		return nil, formatActiveGitWriteError(existing, project)
	}
	select {
	case sem <- struct{}{}:
		m.mu.Unlock()
		var once sync.Once
		return func() {
			once.Do(func() {
				<-sem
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
			return nil, err
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	//Why: Re-check activeGitWrite after acquiring sem so a racing background git launch
	// cannot slip in before we hold the semaphore.
	m.mu.Lock()
	if existing := m.activeGitWrite[repoRoot]; existing != "" {
		m.mu.Unlock()
		<-sem
		return nil, formatActiveGitWriteError(existing, project)
	}
	m.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			<-sem
		})
	}, nil
}

// startGitWorkflowBG launches a background control-plane git fetch or pull under the unified
// launchBGTask supervisor, enforcing per-repository write mutual exclusion, host-scoped
// credentials, SafeGitArgs, --no-rebase, lifecycle tracking, and log secret redaction.
func (m *Manager) startGitWorkflowBG(action, project, repoRoot, resolvedDir string, args []string, timeout time.Duration) (*GitWorkflowResult, error) {
	sem := m.repoWriteLock(repoRoot)
	var (
		ownerID     string
		releaseOnce sync.Once
	)
	//Why: Acquire the per-repository write semaphore non-blockingly and publish the "pending"
	// reservation inside the same m.mu critical section so a concurrent acquireSyncGitWriteLock
	// (including BeginRepoWriteActivityContext) cannot observe an empty activeGitWrite map while
	// sem is already held by a background git operation. Also reject when sync writers are
	// already queued (repoWriteWaiters > 0) so a background launch cannot jump ahead of them
	// and stall queued sync writers behind a long-running fetch/pull. Because the channel send
	// is strictly non-blocking, holding m.mu here cannot deadlock against callers waiting on sem.
	m.mu.Lock()
	if m.repoWriteWaiters[repoRoot] > 0 {
		m.mu.Unlock()
		return nil, fmt.Errorf("another repository write operation is already in progress for %q", project)
	}
	select {
	case sem <- struct{}{}:
		if m.activeGitWrite == nil {
			m.activeGitWrite = make(map[string]string)
		}
		ownerID = "pending"
		m.activeGitWrite[repoRoot] = ownerID
		m.mu.Unlock()
	default:
		existing := m.activeGitWrite[repoRoot]
		m.mu.Unlock()
		if existing != "" {
			return nil, formatActiveGitWriteError(existing, project)
		}
		return nil, fmt.Errorf("another repository write operation is already in progress for %q", project)
	}
	releaseLock := func() {
		releaseOnce.Do(func() {
			m.mu.Lock()
			if ownerID != "" && m.activeGitWrite[repoRoot] == ownerID {
				delete(m.activeGitWrite, repoRoot)
			}
			m.mu.Unlock()
			<-sem
		})
	}
	// Keep releaseLock active until the background task is committed to watchBGTask.
	committed := false
	defer func() {
		if !committed {
			releaseLock()
		}
	}()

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
			commit, releaseSlot, rErr := m.reserveBGSlotWithID(id, repoRoot, func() error {
				if m.activeLifecycle[repoRoot] > 0 {
					return fmt.Errorf("cannot start background git %s while a Dev Container lifecycle operation is in progress for %q", action, project)
				}
				if m.activeScopedDispatch[repoRoot] > 0 {
					return fmt.Errorf("cannot start background git %s while a role-scoped subagent dispatch is active for %q", action, project)
				}
				if existing := m.activeGitWrite[repoRoot]; existing != "" && existing != ownerID {
					return formatActiveGitWriteError(existing, project)
				}
				return nil
			})
			if rErr != nil {
				return nil, nil, rErr
			}
			m.mu.Lock()
			if m.activeGitWrite == nil {
				m.activeGitWrite = make(map[string]string)
			}
			m.activeGitWrite[repoRoot] = id
			ownerID = id
			m.mu.Unlock()
			wrappedCommit := func(cid string, bt *bgTask) error {
				if cErr := commit(cid, bt); cErr != nil {
					return cErr
				}
				committed = true
				return nil
			}
			return wrappedCommit, releaseSlot, nil
		},
		Prepare: func(taskCtx context.Context, _, _ string) (*bgPreparedCmd, error) {
			finalArgs, cmdEnv, creds, pErr := m.prepareControlGitExec(project, repoRoot, resolvedDir, args, true)
			if pErr != nil {
				return nil, pErr
			}
			cmd := exec.CommandContext(taskCtx, "git", finalArgs...)
			cmd.Dir = resolvedDir
			cmd.Env = cmdEnv

			redactMaxLen := creds.RedactMaxLen()
			redactFn := creds.RedactSecrets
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
					releaseLock()
				},
				OnStartError: func(_ *exec.Cmd, startErr error) error {
					if errors.Is(startErr, exec.ErrNotFound) {
						missing := missingToolName(startErr, "git")
						missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, startErr)
						m.NotifyMissingTool("git_workflow", resolvedDir, missing, missingErr)
						return missingErr
					}
					return fmt.Errorf("start background git %s: %w", action, startErr)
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

package subagent

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// dockerSecurityArgs builds the mandatory capability-drop, no-new-privileges,
// and resource limit flags applied to every managed subagent Docker container.
func (e *Engine) dockerSecurityArgs() []string {
	args := []string{
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
	}
	if e.cfg.Container.PidsLimit > 0 {
		args = append(args, "--pids-limit", strconv.Itoa(e.cfg.Container.PidsLimit))
	}
	if mem := strings.TrimSpace(e.cfg.Container.Memory); mem != "" {
		args = append(args, "--memory", mem)
	}
	if cpus := strings.TrimSpace(e.cfg.Container.CPUs); cpus != "" {
		args = append(args, "--cpus", cpus)
	}
	return args
}

func (e *Engine) prepareDockerCommand(
	ctx context.Context,
	req RunRequest,
	workDir, driverBin string,
	driverArgs, baseEnv []string,
	runID string,
) (*PreparedCommand, error) {
	repoRoot := repoRootForWorkDir(e.workspaceRoot, workDir)

	// ModeReview: run in a dedicated ephemeral --read-only container mounting ONLY repoRoot as :ro.
	if req.Mode == ModeReview {
		reviewContainer := fmt.Sprintf("%s-review-%s", e.containerName, runID)
		runArgs := []string{
			"run", "--rm", "-i",
			"--name", reviewContainer,
			"--label", "workspace-mcp.managed=true",
			"--label", "workspace-mcp.role=subagent-review",
		}
		runArgs = append(runArgs, e.dockerSecurityArgs()...)
		runArgs = append(runArgs,
			"--read-only",
			"--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=256m",
			"-v", repoRoot+":"+repoRoot+":ro",
			"-w", workDir,
			"-e", "HOME=/tmp",
		)
		runEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames))
		runEnv = append(runEnv, baseEnv...)
		for _, k := range e.apiKeyNames {
			runArgs = append(runArgs, "-e", k)
			runEnv = append(runEnv, k+"="+e.apiKeyVals[k])
		}
		runArgs = append(runArgs, "--entrypoint", driverBin, strings.TrimSpace(e.cfg.DockerImage))
		runArgs = append(runArgs, driverArgs...)

		//Why: Keep CommandContext because Engine.PrepareCommand installs a custom pc.Cmd.Cancel
		// returning os.ErrProcessDone so os/exec watchCtx triggers full container teardown.
		// ConfigureManagedProcessGroup clears default leader-only Cancel while preserving non-zero
		// WaitDelay (residual watchCtx remains active until the pc.Cmd.Cancel watcher refactor).
		cmd := exec.CommandContext(ctx, e.dockerBinary, runArgs...)
		cmd.Stdin = strings.NewReader(req.Prompt)
		cmd.Env = runEnv
		procutil.ConfigureManagedProcessGroup(cmd)

		var cancelOnce sync.Once
		reaped := &procutil.ReapGuard{}
		cancel := func() {
			cancelOnce.Do(func() {
				reaped.DoIfNotReaped(func() {
					procutil.KillProcessGroupOrProcessGuarded(cmd, syscall.SIGKILL, reaped.SafePostReapKill())
				})
				e.forceRemoveDockerContainer(reviewContainer, baseEnv)
			})
		}
		return &PreparedCommand{
			Cmd:     cmd,
			RunID:   runID,
			Release: func() {},
			Cancel:  cancel,
			reaped:  reaped,
		}, nil
	}

	// Scoped ModeDispatch: run in a dedicated ephemeral per-run container so no detached
	// background process can survive past main process exit and bypass EnforceWritePolicy.
	if req.EnforceScope || len(req.WritablePaths) > 0 {
		scopedContainer := fmt.Sprintf("%s-dispatch-%s-%s", e.containerName, shortRepoHash(repoRoot), runID)
		runArgs := []string{
			"run", "--rm", "-i",
			"--name", scopedContainer,
			"--label", "workspace-mcp.managed=true",
			"--label", "workspace-mcp.role=subagent-dispatch-scoped",
		}
		runArgs = append(runArgs, e.dockerSecurityArgs()...)
		if repoRoot != "" {
			runArgs = append(runArgs, buildScopedDockerRepoMountsWithDenied(repoRoot, req.WritablePaths, req.DeniedPaths)...)
		}
		if sd := e.dispatchSessionDir(repoRoot); sd != "" {
			if err := os.MkdirAll(sd, 0o700); err != nil {
				return nil, fmt.Errorf("create per-repo subagent session_dir %q: %w", sd, err)
			}
			runArgs = append(runArgs, "-v", sd+":"+sd+":rw")
		}
		runArgs = append(runArgs, "-w", workDir)
		runEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames))
		runEnv = append(runEnv, baseEnv...)
		for _, k := range e.apiKeyNames {
			runArgs = append(runArgs, "-e", k)
			runEnv = append(runEnv, k+"="+e.apiKeyVals[k])
		}
		runArgs, runEnv = appendDockerEnv(runArgs, runEnv, req.ExtraEnv)
		runArgs = append(runArgs, "--entrypoint", driverBin, strings.TrimSpace(e.cfg.DockerImage))
		runArgs = append(runArgs, driverArgs...)

		//Why: Keep CommandContext because Engine.PrepareCommand installs a custom pc.Cmd.Cancel
		// returning os.ErrProcessDone so os/exec watchCtx triggers full container teardown.
		// ConfigureManagedProcessGroup clears default leader-only Cancel while preserving non-zero
		// WaitDelay (residual watchCtx remains active until the pc.Cmd.Cancel watcher refactor).
		cmd := exec.CommandContext(ctx, e.dockerBinary, runArgs...)
		cmd.Stdin = strings.NewReader(req.Prompt)
		cmd.Env = runEnv
		procutil.ConfigureManagedProcessGroup(cmd)

		var cancelOnce sync.Once
		reaped := &procutil.ReapGuard{}
		cancel := func() {
			cancelOnce.Do(func() {
				reaped.DoIfNotReaped(func() {
					procutil.KillProcessGroupOrProcessGuarded(cmd, syscall.SIGKILL, reaped.SafePostReapKill())
				})
				e.forceRemoveDockerContainer(scopedContainer, baseEnv)
			})
		}
		return &PreparedCommand{
			Cmd:     cmd,
			RunID:   runID,
			Release: func() {},
			Cancel:  cancel,
			reaped:  reaped,
		}, nil
	}

	// ModeDispatch: per-repo hardened managed container mounting ONLY repoRoot as :rw.
	dispatchContainer := fmt.Sprintf("%s-dispatch-%s", e.containerName, shortRepoHash(repoRoot))
	e.mu.Lock()
	mc := e.containers[dispatchContainer]
	if mc == nil {
		mc = &managedContainer{name: dispatchContainer, repoRoot: repoRoot}
		e.containers[dispatchContainer] = mc
	}
	mc.activeRuns++
	mc.lastUsed = time.Now()
	e.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			e.mu.Lock()
			if cur := e.containers[dispatchContainer]; cur != nil {
				if cur.activeRuns > 0 {
					cur.activeRuns--
				}
				cur.lastUsed = time.Now()
			}
			e.mu.Unlock()
		})
	}

	if err := e.ensureDispatchDockerContainer(ctx, dispatchContainer, repoRoot, baseEnv); err != nil {
		release()
		return nil, err
	}

	// Record the container-side PID via POSIX sh before `exec "$@"` replaces sh with the driver
	// (preserving stdin, stdout, stderr, and exit code under the exact same PID).
	pidFile := "/tmp/ws-pi-" + runID + ".pid"
	execArgs := make([]string, 0, len(driverArgs)+13+len(req.ExtraEnv)*2)
	execArgs = append(execArgs, "exec", "-i", "-w", workDir, "-e", "WORKSPACE_MCP_RUN_ID="+runID)
	execEnv := make([]string, 0, len(baseEnv)+len(req.ExtraEnv))
	execEnv = append(execEnv, baseEnv...)
	execArgs, execEnv = appendDockerEnv(execArgs, execEnv, req.ExtraEnv)
	execArgs = append(execArgs, dispatchContainer,
		"sh", "-c", `printf '%s\n' "$$" > "$1"; shift; exec "$@"`, "_", pidFile, driverBin,
	)
	execArgs = append(execArgs, driverArgs...)

	//Why: Keep CommandContext because Engine.PrepareCommand installs a custom pc.Cmd.Cancel
	// returning os.ErrProcessDone so os/exec watchCtx triggers full container teardown.
	// ConfigureManagedProcessGroup clears default leader-only Cancel while preserving non-zero
	// WaitDelay (residual watchCtx remains active until the pc.Cmd.Cancel watcher refactor).
	cmd := exec.CommandContext(ctx, e.dockerBinary, execArgs...)
	cmd.Stdin = strings.NewReader(req.Prompt)
	cmd.Env = execEnv
	procutil.ConfigureManagedProcessGroup(cmd)

	var cancelOnce sync.Once
	reaped := &procutil.ReapGuard{}
	cancel := func() {
		cancelOnce.Do(func() {
			reaped.DoIfNotReaped(func() {
				procutil.KillProcessGroupOrProcessGuarded(cmd, syscall.SIGKILL, reaped.SafePostReapKill())
			})
			e.killDockerRun(dispatchContainer, pidFile, runID, baseEnv)
		})
	}

	return &PreparedCommand{
		Cmd:     cmd,
		RunID:   runID,
		Release: release,
		Cancel:  cancel,
		reaped:  reaped,
	}, nil
}

func (e *Engine) forceRemoveDockerContainer(containerName string, baseEnv []string) {
	if e == nil || e.runtime != "docker" || strings.TrimSpace(containerName) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rmCmd := exec.CommandContext(ctx, e.dockerBinary, "rm", "-f", containerName)
	rmCmd.Env = baseEnv
	_ = rmCmd.Run()
}

func (e *Engine) killDockerRun(containerName, pidFile, runID string, baseEnv []string) {
	if e == nil || e.runtime != "docker" || strings.TrimSpace(containerName) == "" || (strings.TrimSpace(pidFile) == "" && strings.TrimSpace(runID) == "") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cleanupScript := `
pid_file="$1"
tag="$2"
pid=""
if [ -n "$pid_file" ]; then
  pid=$(cat "$pid_file" 2>/dev/null || true)
  rm -f "$pid_file"
fi
kill_tagged() {
  sig="$1"
  #Why: Verify /proc/$pid/environ still carries WORKSPACE_MCP_RUN_ID=$tag before raw
  # PID/PGID signaling so a recycled PID in a shared per-repo container is never killed.
  if [ -n "$pid" ]; then
    if [ -z "$tag" ] || tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -Fxq "WORKSPACE_MCP_RUN_ID=$tag"; then
      kill -"$sig" -- -"$pid" "$pid" 2>/dev/null || true
    fi
  fi
  if [ -n "$tag" ]; then
    for p in /proc/[0-9]*; do
      pnum="${p#/proc/}"
      if [ "$pnum" = "1" ] || [ "$pnum" = "$$" ]; then continue; fi
      if tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -Fxq "WORKSPACE_MCP_RUN_ID=$tag"; then
        kill -"$sig" "$pnum" 2>/dev/null || true
      fi
    done
  fi
}
kill_tagged TERM
sleep 0.2
kill_tagged KILL
`
	killCmd := exec.CommandContext(ctx, e.dockerBinary,
		"exec", containerName,
		"sh", "-c", cleanupScript, "_", pidFile, runID,
	)
	killCmd.Env = baseEnv
	_ = killCmd.Run()
}

// lockContainers acquires the per-engine container lifecycle lock while respecting ctx
// cancellation so Drain/ReclaimIdle never block past their context deadline when another
// goroutine is executing slow Docker CLI operations.
func (e *Engine) lockContainers(ctx context.Context) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	e.containerSemOnce.Do(func() {
		if e.containerSem == nil {
			e.containerSem = make(chan struct{}, 1)
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case e.containerSem <- struct{}{}:
		return func() { <-e.containerSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *Engine) ensureDispatchDockerContainer(ctx context.Context, containerName, repoRoot string, baseEnv []string) error {
	unlock, err := e.lockContainers(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	inspectCmd := exec.Command(e.dockerBinary, "inspect", "-f", "{{.State.Running}}", containerName)
	inspectCmd.Env = baseEnv
	out, inspectErr := procutil.OutputWithContext(ctx, inspectCmd)
	if inspectErr == nil && strings.TrimSpace(string(out)) == "true" {
		e.mu.Lock()
		if mc := e.containers[containerName]; mc != nil {
			mc.running = true
			mc.lastUsed = time.Now()
		}
		e.mu.Unlock()
		return nil
	}
	//Why: A canceled inspect exits via group SIGKILL (*exec.ExitError, not context.Canceled);
	// falling through would issue `docker rm -f` against a live shared per-repo container.
	if err := ctx.Err(); err != nil {
		return err
	}

	// Remove any stopped/stale container with the same name before launching cleanly.
	rmCmd := exec.Command(e.dockerBinary, "rm", "-f", containerName)
	rmCmd.Env = baseEnv
	_ = procutil.RunWithContext(ctx, rmCmd)

	runArgs := []string{
		"run", "-d",
		"--name", containerName,
		"--label", "workspace-mcp.managed=true",
		"--label", "workspace-mcp.role=subagent-dispatch",
	}
	runArgs = append(runArgs, e.dockerSecurityArgs()...)
	if repoRoot != "" {
		runArgs = append(runArgs, "-v", repoRoot+":"+repoRoot+":rw")
	}
	if sd := e.dispatchSessionDir(repoRoot); sd != "" {
		if err := os.MkdirAll(sd, 0o700); err != nil {
			return fmt.Errorf("create per-repo subagent session_dir %q: %w", sd, err)
		}
		runArgs = append(runArgs, "-v", sd+":"+sd+":rw")
	}

	// Pass only env var names via `-e NAME` and supply values via cmd.Env so API keys
	// never appear in process arguments or `ps` output.
	runEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames))
	runEnv = append(runEnv, baseEnv...)
	for _, k := range e.apiKeyNames {
		runArgs = append(runArgs, "-e", k)
		runEnv = append(runEnv, k+"="+e.apiKeyVals[k])
	}

	runArgs = append(runArgs,
		"--entrypoint", "sh",
		strings.TrimSpace(e.cfg.DockerImage),
		"-c", "while true; do sleep 3600; done",
	)

	//Why: Bail out before attempting docker run/cleanup if ctx was canceled after rmCmd,
	// so a pre-canceled run never reaches the destructive rm -f cleanup fallback.
	if err := ctx.Err(); err != nil {
		return err
	}

	//Why: procutil.RunWithContext tears down the full process group and bounds pipe draining via WaitDelay.
	runCmd := exec.Command(e.dockerBinary, runArgs...)
	runCmd.Env = runEnv
	var outBuf strings.Builder
	runCmd.Stdout, runCmd.Stderr = &outBuf, &outBuf
	if err := procutil.RunWithContext(ctx, runCmd); err != nil {
		// Best-effort cleanup in case docker daemon created the container before ctx cancellation/error.
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		cleanCmd := exec.Command(e.dockerBinary, "rm", "-f", containerName)
		cleanCmd.Env = baseEnv
		_ = procutil.RunWithContext(cleanCtx, cleanCmd)
		cleanCancel()
		return fmt.Errorf("start subagent docker container %q: %w: %s", containerName, err, e.RedactString(strings.TrimSpace(outBuf.String())))
	}

	e.mu.Lock()
	if mc := e.containers[containerName]; mc != nil {
		mc.running = true
		mc.lastUsed = time.Now()
	}
	e.mu.Unlock()
	return nil
}

// ReclaimIdle stops and removes any managed DinD dispatch subagent containers that have been
// idle longer than subagent.idle_ttl with no active runs.
func (e *Engine) ReclaimIdle(ctx context.Context, now time.Time) bool {
	if e == nil || e.runtime != "docker" || e.cfg.IdleTTL.Duration <= 0 {
		return false
	}

	// Fast path without blocking on containerSem when clearly nothing is reclaimable.
	e.mu.Lock()
	hasCandidate := false
	for _, mc := range e.containers {
		if mc.running && mc.activeRuns == 0 && !mc.lastUsed.IsZero() && now.Sub(mc.lastUsed) >= e.cfg.IdleTTL.Duration {
			hasCandidate = true
			break
		}
	}
	e.mu.Unlock()
	if !hasCandidate {
		return false
	}

	// Serialize against ensureDispatchDockerContainer so a new run cannot inspect & exec
	// against a container that is mid-removal.
	unlock, err := e.lockContainers(ctx)
	if err != nil {
		return false
	}
	defer unlock()

	var toRemove []string
	e.mu.Lock()
	for name, mc := range e.containers {
		if mc.running && mc.activeRuns == 0 && !mc.lastUsed.IsZero() && now.Sub(mc.lastUsed) >= e.cfg.IdleTTL.Duration {
			toRemove = append(toRemove, name)
		}
	}
	e.mu.Unlock()

	if len(toRemove) == 0 {
		return false
	}

	baseEnv := e.output.FilterEnv(os.Environ())
	reclaimedAny := false
	for _, name := range toRemove {
		rmCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		rmCmd := exec.CommandContext(rmCtx, e.dockerBinary, "rm", "-f", name)
		rmCmd.Env = baseEnv
		out, err := rmCmd.CombinedOutput()
		rmCtxErr := rmCtx.Err()
		cancel()
		if err != nil {
			if rmCtxErr != nil || !isDockerContainerNotFound(out) {
				slog.Warn("failed to remove idle subagent docker container; will retry on next sweep", "container", name, "error", err)
				continue
			}
		}
		e.mu.Lock()
		if mc := e.containers[name]; mc != nil {
			mc.running = false
			if mc.activeRuns == 0 {
				delete(e.containers, name)
			}
		}
		e.mu.Unlock()
		reclaimedAny = true
	}
	return reclaimedAny
}

func (e *Engine) removeManagedContainers(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	unlock, err := e.lockContainers(ctx)
	if err != nil {
		return false
	}
	defer unlock()

	var toRemove []string
	e.mu.Lock()
	for name := range e.containers {
		toRemove = append(toRemove, name)
	}
	e.mu.Unlock()

	if len(toRemove) == 0 {
		return ctx.Err() == nil
	}
	baseEnv := e.output.FilterEnv(os.Environ())
	allRemoved := true
	for _, name := range toRemove {
		if ctx.Err() != nil {
			return false
		}
		rmCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		rmCmd := exec.CommandContext(rmCtx, e.dockerBinary, "rm", "-f", name)
		rmCmd.Env = baseEnv
		out, err := rmCmd.CombinedOutput()
		rmCtxErr := rmCtx.Err()
		cancel()
		if err != nil {
			if rmCtxErr != nil || !isDockerContainerNotFound(out) {
				//Why: Retain failed containers in e.containers so subsequent Drain/Shutdown
				// or ReclaimIdle retries can still clean them up instead of reporting drained.
				slog.Warn("failed to remove managed subagent docker container during drain; retaining for retry", "container", name, "error", err)
				allRemoved = false
				continue
			}
			//Why: Treat "No such container" as already removed so stale entries from external
			// removal or daemon restarts never cause Drain() to fail permanently.
			slog.Debug("managed subagent docker container already removed before drain", "container", name)
		}
		e.mu.Lock()
		if mc := e.containers[name]; mc != nil {
			mc.running = false
			if mc.activeRuns == 0 {
				delete(e.containers, name)
			}
		}
		e.mu.Unlock()
	}
	return allRemoved && ctx.Err() == nil
}

func isDockerContainerNotFound(output []byte) bool {
	lower := strings.ToLower(string(output))
	return strings.Contains(lower, "no such container") ||
		strings.Contains(lower, "no such object")
}

// buildScopedDockerRepoMounts builds Docker -v mount flags for role-scoped dispatch.
// Mirroring direct-mode Landlock confinement, the repository root is mounted read-only
// and only concrete writable directories derived from writableGlobs are overlaid :rw.
// When a top-level file glob requires the repository root itself to be :rw, .git and
// pre-existing skipped dependency directories are overlaid :ro so they cannot be poisoned.
func buildScopedDockerRepoMounts(repoRoot string, writableGlobs []string) []string {
	return buildScopedDockerRepoMountsWithDenied(repoRoot, writableGlobs, nil)
}

func buildScopedDockerRepoMountsWithDenied(repoRoot string, writableGlobs, deniedGlobs []string) []string {
	cleanRoot := filepath.Clean(repoRoot)
	realRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		realRoot = cleanRoot
	}
	rwDirs := DeriveLandlockRWDirsWithDenied(cleanRoot, writableGlobs, deniedGlobs)
	rootWritable := false
	for _, d := range rwDirs {
		if filepath.Clean(d) == cleanRoot || filepath.Clean(d) == realRoot {
			rootWritable = true
			break
		}
	}
	deniedOverlays := deriveConcreteDeniedPaths(cleanRoot, deniedGlobs)
	seenRO := make(map[string]struct{}, len(deniedOverlays)+4)
	appendRO := func(args []string, p string) []string {
		cp := filepath.Clean(p)
		if _, ok := seenRO[cp]; ok {
			return args
		}
		seenRO[cp] = struct{}{}
		return append(args, "-v", cp+":"+cp+":ro")
	}
	if !rootWritable {
		args := []string{"-v", cleanRoot + ":" + cleanRoot + ":ro"}
		for _, d := range rwDirs {
			args = append(args, "-v", d+":"+d+":rw")
		}
		for _, p := range collectNestedProtectedDockerOverlays(cleanRoot, rwDirs, writableGlobs, deniedGlobs) {
			args = appendRO(args, p)
		}
		for _, dp := range deniedOverlays {
			args = appendRO(args, dp)
		}
		return args
	}

	args := []string{"-v", cleanRoot + ":" + cleanRoot + ":rw"}
	for _, protected := range []string{".git", "node_modules", "vendor", ".venv"} {
		if protected != ".git" && matchesRoleAnyGlob(protected, writableGlobs) && !matchesRoleAnyGlob(protected, deniedGlobs) {
			continue
		}
		p := filepath.Join(cleanRoot, protected)
		if info, lerr := os.Lstat(p); lerr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			args = appendRO(args, p)
		}
	}
	for _, p := range collectNestedProtectedDockerOverlays(cleanRoot, []string{cleanRoot}, writableGlobs, deniedGlobs) {
		args = appendRO(args, p)
	}
	for _, dp := range deniedOverlays {
		args = appendRO(args, dp)
	}
	return args
}

// collectNestedProtectedDockerOverlays walks each writable mount root beneath cleanRoot
// (without following symlinks) and returns deterministic paths for any nested .git
// entries (directories or submodule/worktree files) and non-writable protected dependency
// directories so Docker bind-mount overlays prevent writes even inside writable subtrees.
func collectNestedProtectedDockerOverlays(cleanRoot string, searchRoots, writableGlobs, deniedGlobs []string) []string {
	var overlays []string
	seen := make(map[string]struct{})
	for _, base := range searchRoots {
		cleanBase := filepath.Clean(base)
		_ = filepath.WalkDir(cleanBase, func(entryPath string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if filepath.Clean(entryPath) == cleanRoot {
				return nil
			}
			//Why: Never descend into symlinks when discovering nested protected overlays.
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			name := security.NormalizePathSegment(d.Name())
			if strings.EqualFold(name, ".git") {
				cp := filepath.Clean(entryPath)
				if _, ok := seen[cp]; !ok {
					seen[cp] = struct{}{}
					overlays = append(overlays, cp)
				}
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() && (name == "node_modules" || name == "vendor" || name == ".venv") {
				rel, relErr := filepath.Rel(cleanRoot, entryPath)
				if relErr == nil {
					relSlash := filepath.ToSlash(rel)
					if !matchesRoleAnyGlob(relSlash, writableGlobs) || matchesRoleAnyGlob(relSlash, deniedGlobs) {
						cp := filepath.Clean(entryPath)
						if _, ok := seen[cp]; !ok {
							seen[cp] = struct{}{}
							overlays = append(overlays, cp)
						}
						return filepath.SkipDir
					}
				}
			}
			return nil
		})
	}
	sort.Strings(overlays)
	return overlays
}

// appendDockerEnv passes only `-e NAME` in Docker CLI arguments and supplies `NAME=VALUE`
// through the docker process environment so secrets (such as bridge bearer tokens) never
// appear in process argv (/proc/<pid>/cmdline).
func appendDockerEnv(args, env, extraEnv []string) ([]string, []string) {
	for _, kv := range extraEnv {
		k, _, hasEq := strings.Cut(kv, "=")
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		args = append(args, "-e", k)
		if hasEq {
			env = append(env, kv)
		}
	}
	return args, env
}

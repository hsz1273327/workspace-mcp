package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
)

// Mode identifies how commands are executed for a workspace.
type Mode string

const (
	// ModeAuto routes repositories with .devcontainer/devcontainer.json to DevContainerExecutor
	// and all other repositories to DirectExecutor.
	ModeAuto Mode = "auto"
	// ModeDirect runs commands directly on the host.
	ModeDirect Mode = "direct"
	// ModeDevContainer always runs commands inside the repository's Dev Container.
	ModeDevContainer Mode = "devcontainer"
)

const devContainerExecIDEnvKey = "WORKSPACE_MCP_EXEC_ID"

// POSIX sh wrappers used by DevContainerExecutor to avoid shell-quoting issues and support
// minimal container images (such as Alpine) that only ship /bin/sh.
// Callers must pass a placeholder command_name ("_") as $0 so user arguments start at $1.
const (
	devContainerShellFallbackScript       = `if command -v bash >/dev/null 2>&1; then exec bash -c "$1"; else exec sh -c "$1"; fi`
	devContainerSubdirShellFallbackScript = `cd -- "$1" && if command -v bash >/dev/null 2>&1; then exec bash -c "$2"; else exec sh -c "$2"; fi`
	devContainerSubdirExecScript          = `cd -- "$1" && shift && exec "$@"`
	devContainerCleanupExecScript         = `target="` + devContainerExecIDEnvKey + `=$1"; pids=""; for p in /proc/[0-9]*; do pid=${p#/proc/}; [ "$pid" = "1" ] && continue; [ "$pid" = "$$" ] && continue; [ -r "$p/environ" ] || continue; if tr '\000' '\n' < "$p/environ" 2>/dev/null | grep -Fx -e "$target" >/dev/null 2>&1; then pids="$pids $pid"; fi; done; if [ -n "$pids" ]; then kill -9 $pids 2>/dev/null || true; fi`
)

// CommandSpec describes a command to prepare for execution.
// RepoRoot is the canonical repository root (<workspace.root>/<host>/<owner>/<repo>) that
// owns .devcontainer/devcontainer.json; when empty, executors fall back to WorkDir.
// ExecID is an optional per-execution identifier injected into Dev Container executions via
// --remote-env WORKSPACE_MCP_EXEC_ID=<ExecID> so orphaned in-container descendants can be
// terminated cleanly on timeout or kill_bg.
type CommandSpec struct {
	ProjectName string
	RepoRoot    string
	WorkDir     string
	ExecID      string
	Command     string
	Args        []string
	Env         []string
}

// Executor prepares an exec.Cmd for a specific runtime backend.
type Executor interface {
	Mode() Mode
	PrepareCommand(ctx context.Context, spec CommandSpec) (*exec.Cmd, error)
}

// DirectExecutor executes commands directly in the host environment.
type DirectExecutor struct{}

// Mode returns ModeDirect.
func (e *DirectExecutor) Mode() Mode {
	return ModeDirect
}

// PrepareCommand builds a direct host exec.Cmd rooted at spec.WorkDir.
func (e *DirectExecutor) PrepareCommand(ctx context.Context, spec CommandSpec) (*exec.Cmd, error) {
	//Why: Keep cmd.ctx nil to stay consistent with DevContainerExecutor.PrepareCommand and avoid watchCtx + WaitDelay bypass.
	cmd := exec.Command(spec.Command, spec.Args...)
	cmd.Dir = spec.WorkDir
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	return cmd, nil
}

type isRunningFunc func(ctx context.Context, workspaceFolder string) (bool, error)
type upContainerFunc func(ctx context.Context, workspaceFolder string) error
type stopContainerFunc func(ctx context.Context, workDir string) error
type cleanupExecFunc func(ctx context.Context, workspaceFolder, execID string) error
type validateConfigFunc func(workspaceFolder string) error

// DevContainerExecutor delegates command execution to the devcontainer CLI,
// starting containers on demand with per-repository startup serialization and
// tracking last-used timestamps for idle reclamation.
type DevContainerExecutor struct {
	cli           string
	mu            sync.Mutex
	lastUsed      map[string]time.Time
	wsLocks       map[string]*sync.Mutex
	nowFn         func() time.Time
	isRunningFn   isRunningFunc
	upFn          upContainerFunc
	stopFn        stopContainerFunc
	cleanupExecFn cleanupExecFunc
	validateFn    validateConfigFunc
	envFilter     func([]string) []string
}

// SetEnvFilter configures an optional config-aware environment filter (such as
// OutputProcessor.FilterEnv) applied before SanitizeDevContainerEnv on every
// devcontainer CLI invocation.
func (e *DevContainerExecutor) SetEnvFilter(fn func([]string) []string) {
	e.mu.Lock()
	e.envFilter = fn
	e.mu.Unlock()
}

// SetEnvFilterIfUnset configures fn only when no env filter has been set yet.
func (e *DevContainerExecutor) SetEnvFilterIfUnset(fn func([]string) []string) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	if e.envFilter == nil {
		e.envFilter = fn
	}
	e.mu.Unlock()
}

func (e *DevContainerExecutor) sanitizeEnv(env []string) []string {
	e.mu.Lock()
	filter := e.envFilter
	e.mu.Unlock()
	if filter != nil {
		env = filter(env)
	}
	return SanitizeDevContainerEnv(env)
}

// NewDevContainerExecutor creates a DevContainerExecutor using the given CLI binary name or path.
func NewDevContainerExecutor(cli string) *DevContainerExecutor {
	if strings.TrimSpace(cli) == "" {
		cli = "devcontainer"
	}
	e := &DevContainerExecutor{
		cli:      cli,
		lastUsed: make(map[string]time.Time),
		wsLocks:  make(map[string]*sync.Mutex),
		nowFn:    time.Now,
	}
	e.validateFn = e.validateDevContainerConfig
	e.isRunningFn = e.isDevContainerRunning
	e.stopFn = e.stopDevContainerByFolder
	e.cleanupExecFn = e.cleanupDevContainerExecByID
	e.upFn = e.runDevContainerUp
	return e
}

func (e *DevContainerExecutor) validateDevContainerConfig(workspaceFolder string) error {
	lookupEnv := envSliceLookup(e.sanitizeEnv(os.Environ()))
	return ValidateDevContainerConfigWithLookup(workspaceFolder, lookupEnv)
}

// ValidateConfig validates workspaceFolder's Dev Container configuration using the
// executor's sanitized and envFilter-applied lookup environment.
func (e *DevContainerExecutor) ValidateConfig(workspaceFolder string) error {
	return e.validateConfig(workspaceFolder)
}

// Mode returns ModeDevContainer.
func (e *DevContainerExecutor) Mode() Mode {
	return ModeDevContainer
}

func (e *DevContainerExecutor) workspaceLock(folder string) *sync.Mutex {
	key := normalizeRepoKey(folder)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.wsLocks == nil {
		e.wsLocks = make(map[string]*sync.Mutex)
	}
	lk, ok := e.wsLocks[key]
	if !ok {
		lk = &sync.Mutex{}
		e.wsLocks[key] = lk
	}
	return lk
}

func (e *DevContainerExecutor) buildDevContainerUpArgs(workspaceFolder string, rebuild bool) ([]string, func(), error) {
	noop := func() {}
	folder := normalizeRepoKey(workspaceFolder)
	if folder == "" {
		return nil, noop, errors.New("workspace folder cannot be empty")
	}
	args := []string{"up"}
	if rebuild {
		args = append(args, "--remove-existing-container")
	}
	//Why: Perform a single load-to-snapshot via resolveDevContainerConfig and fail closed
	// on any error including os.ErrNotExist. Never fall back to a second unpinned
	// validateConfig read, which would allow a config created mid-flight to run without
	// --override-config.
	lookupEnv := envSliceLookup(e.sanitizeEnv(os.Environ()))
	cfg, _, err := resolveDevContainerConfig(folder, lookupEnv)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, noop, fmt.Errorf("repository %q has no .devcontainer/devcontainer.json: %w", folder, err)
		}
		return nil, noop, err
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, noop, fmt.Errorf("marshal resolved devcontainer config: %w", err)
	}
	f, err := os.CreateTemp("", "workspace-mcp-devcontainer-*.json")
	if err != nil {
		return nil, noop, fmt.Errorf("create devcontainer override config: %w", err)
	}
	overridePath := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(overridePath)
		return nil, noop, fmt.Errorf("write devcontainer override config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(overridePath)
		return nil, noop, fmt.Errorf("close devcontainer override config: %w", err)
	}
	cleanup := func() { _ = os.Remove(overridePath) }
	args = append(args, "--override-config", overridePath, "--workspace-folder", folder)
	return args, cleanup, nil
}

func (e *DevContainerExecutor) runDevContainerUp(ctx context.Context, workspaceFolder string) error {
	args, cleanup, err := e.buildDevContainerUpArgs(workspaceFolder, false)
	if err != nil {
		return err
	}
	defer cleanup()
	if _, err := exec.LookPath(e.cli); err != nil {
		return fmt.Errorf("required tool %q not found in PATH; install @devcontainers/cli on the host or use the workspace-mcp Docker image: %w", e.cli, err)
	}
	//Why: Keep cmd.ctx nil so procutil.RunWithContext owns cancellation without Go's watchCtx + WaitDelay bypass.
	cmd := exec.Command(e.cli, args...)
	cmd.Dir = workspaceFolder
	cmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	out, err := runBoundedCombinedOutput(ctx, cmd, maxDevContainerLifecycleOutputBytes)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("devcontainer up timed out (image pull or container build may still be needed); call devcontainer_control with action=\"up\" and background=true, then wait with wait_bg/poll_bg before running commands: %w (%s)", ctx.Err(), out)
		}
		return fmt.Errorf("devcontainer up failed: %w (%s)", err, out)
	}
	return nil
}

func (e *DevContainerExecutor) validateConfig(workspaceFolder string) error {
	if e.validateFn == nil {
		return nil
	}
	return e.validateFn(workspaceFolder)
}

// EnsureUp starts or reuses the Dev Container for workspaceFolder on demand.
// Concurrent calls for the same workspaceFolder are serialized to avoid duplicate startups.
func (e *DevContainerExecutor) EnsureUp(ctx context.Context, workspaceFolder string) error {
	//Why: Normalize once at entry so locks, tracking, docker label queries, and CLI args agree.
	folder := normalizeRepoKey(workspaceFolder)
	if folder == "" {
		return errors.New("workspace folder cannot be empty")
	}

	lk := e.workspaceLock(folder)
	lk.Lock()
	defer lk.Unlock()

	if err := e.validateConfig(folder); err != nil {
		return err
	}

	if e.isRunningFn != nil {
		if running, err := e.isRunningFn(ctx, folder); err == nil && running {
			e.Touch(folder)
			return nil
		}
	}

	if err := e.upFn(ctx, folder); err != nil {
		return err
	}
	e.Touch(folder)
	return nil
}

// PrepareCommand ensures the Dev Container is running on demand and wraps the requested
// command in `devcontainer exec --workspace-folder <repoRoot> ...`, with POSIX sh fallback
// when a minimal container image does not ship bash and automatic cd when spec.WorkDir
// points to a subdirectory inside spec.RepoRoot.
func (e *DevContainerExecutor) PrepareCommand(ctx context.Context, spec CommandSpec) (*exec.Cmd, error) {
	//Why: Normalize once at entry so exec args, EnsureUp locks/tracking, and label filters agree.
	folder := normalizeRepoKey(spec.RepoRoot)
	if folder == "" {
		folder = normalizeRepoKey(spec.WorkDir)
	}
	if err := e.EnsureUp(ctx, folder); err != nil {
		return nil, err
	}

	relSubDir := computeRelativeSubdir(folder, spec.WorkDir)
	args := buildDevContainerExecArgs(folder, relSubDir, spec.ExecID, spec.Command, spec.Args)

	//Why: Keep cmd.ctx nil so callers using ConfigureManagedProcessGroup/WaitWithContext do not spawn Go's watchCtx.
	cmd := exec.Command(e.cli, args...)
	cmd.Dir = spec.WorkDir
	if len(spec.Env) > 0 {
		cmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(spec.Env))
	} else {
		cmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	}
	e.Touch(folder)
	return cmd, nil
}

// CleanupExecution terminates any orphaned in-container processes tagged with
// WORKSPACE_MCP_EXEC_ID=<execID> inside the running Dev Container for workspaceFolder.
func (e *DevContainerExecutor) CleanupExecution(ctx context.Context, workspaceFolder, execID string) error {
	//Why: Normalize once at entry so docker label filters match EnsureUp/Stop tracking keys.
	folder := normalizeRepoKey(workspaceFolder)
	id := strings.TrimSpace(execID)
	if folder == "" || id == "" || e.cleanupExecFn == nil {
		return nil
	}
	return e.cleanupExecFn(ctx, folder, id)
}

// computeRelativeSubdir returns the slash-normalized path of workDir relative to repoRoot,
// or "" when workDir equals repoRoot or is outside it.
func computeRelativeSubdir(repoRoot, workDir string) string {
	if workDir == "" || repoRoot == "" || workDir == repoRoot {
		return ""
	}
	rel, err := filepath.Rel(repoRoot, workDir)
	if err != nil || rel == "." || rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(rel)
}

func buildDevContainerExecArgs(workspaceFolder, relSubDir, execID, command string, args []string) []string {
	prefix := []string{"exec", "--workspace-folder", workspaceFolder}
	if trimmedID := strings.TrimSpace(execID); trimmedID != "" {
		prefix = append(prefix, "--remote-env", devContainerExecIDEnvKey+"="+trimmedID)
	}

	// For shell commands ("bash -c <script>"), probe for bash inside the container and
	// transparently fall back to POSIX sh so minimal images (e.g. Alpine) still work.
	if command == "bash" && len(args) == 2 && args[0] == "-c" {
		if relSubDir != "" {
			return append(prefix, "sh", "-c", devContainerSubdirShellFallbackScript, "_", relSubDir, args[1])
		}
		return append(prefix, "sh", "-c", devContainerShellFallbackScript, "_", args[1])
	}

	if relSubDir != "" {
		out := make([]string, 0, len(prefix)+6+len(args))
		out = append(out, prefix...)
		out = append(out, "sh", "-c", devContainerSubdirExecScript, "_", relSubDir, command)
		out = append(out, args...)
		return out
	}

	out := make([]string, 0, len(prefix)+1+len(args))
	out = append(out, prefix...)
	out = append(out, command)
	out = append(out, args...)
	return out
}

// Touch records the latest activity timestamp for workspaceFolder to support idle container tracking.
func (e *DevContainerExecutor) Touch(workspaceFolder string) {
	key := normalizeRepoKey(workspaceFolder)
	if key == "" {
		return
	}
	e.mu.Lock()
	if e.lastUsed == nil {
		e.lastUsed = make(map[string]time.Time)
	}
	e.lastUsed[key] = e.nowFn()
	e.mu.Unlock()
}

// TouchIfTracked refreshes the activity timestamp for workspaceFolder only if it is
// already tracked as an active Dev Container, avoiding spurious tracking of direct-mode repos.
func (e *DevContainerExecutor) TouchIfTracked(workspaceFolder string) {
	key := normalizeRepoKey(workspaceFolder)
	if key == "" {
		return
	}
	e.mu.Lock()
	if _, ok := e.lastUsed[key]; ok {
		e.lastUsed[key] = e.nowFn()
	}
	e.mu.Unlock()
}

// LastUsed returns the most recent usage timestamp for workspaceFolder, if tracked.
func (e *DevContainerExecutor) LastUsed(workspaceFolder string) (time.Time, bool) {
	key := normalizeRepoKey(workspaceFolder)
	if key == "" {
		return time.Time{}, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.lastUsed[key]
	return t, ok
}

// ReclaimIdle stops tracked Dev Containers that have been idle longer than idleTTL,
// skipping any repositories present in activeFolders (which currently have running sync
// or background tasks), and returns the workspace paths successfully reclaimed.
func (e *DevContainerExecutor) ReclaimIdle(ctx context.Context, idleTTL time.Duration, activeFolders map[string]struct{}) []string {
	if idleTTL <= 0 {
		return nil
	}
	now := e.nowFn()
	e.mu.Lock()
	var stale []string
	for dir, ts := range e.lastUsed {
		if now.Sub(ts) >= idleTTL {
			stale = append(stale, dir)
		}
	}
	e.mu.Unlock()

	var reclaimed []string
	normActive := make(map[string]struct{}, len(activeFolders))
	for k := range activeFolders {
		if nk := normalizeRepoKey(k); nk != "" {
			normActive[nk] = struct{}{}
		}
	}
	for _, dir := range stale {
		if _, active := normActive[normalizeRepoKey(dir)]; active {
			slog.Debug("skipping idle devcontainer reclaim due to active task", "repo_root", dir)
			e.TouchIfTracked(dir)
			continue
		}

		// Serialize idle re-check and container stop against concurrent EnsureUp/StartBG
		// on the same workspace folder (lock order: workspaceLock -> e.mu).
		func() {
			lk := e.workspaceLock(dir)
			lk.Lock()
			defer lk.Unlock()

			e.mu.Lock()
			ts, ok := e.lastUsed[dir]
			idleFor := e.nowFn().Sub(ts)
			stillStale := ok && idleFor >= idleTTL
			e.mu.Unlock()
			if !stillStale {
				return
			}

			if err := e.stopFn(ctx, dir); err != nil {
				slog.Debug("failed to stop idle devcontainer", "repo_root", dir, "error", err)
				return
			}

			//Why: Evict unconditionally after stopFn succeeds so a concurrent TouchIfTracked
			// cannot leave a stopped container tracked and cause task-layer lifecycle guards to
			// skip implicit `devcontainer up` checks.
			e.mu.Lock()
			delete(e.lastUsed, dir)
			e.mu.Unlock()
			slog.Info("reclaimed idle devcontainer",
				"repo_root", dir,
				"idle_for", idleFor.Round(time.Second).String(),
			)
			reclaimed = append(reclaimed, dir)
		}()
	}
	return reclaimed
}

func (e *DevContainerExecutor) isDevContainerRunning(ctx context.Context, workspaceFolder string) (bool, error) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return false, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	filter := "label=devcontainer.local_folder=" + workspaceFolder
	psCmd := exec.Command(dockerPath, "ps", "-q", "--filter", filter, "--filter", "status=running")
	psCmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	out, err := procutil.OutputWithContext(checkCtx, psCmd)
	if err != nil {
		return false, err
	}
	return len(strings.Fields(string(out))) > 0, nil
}

func (e *DevContainerExecutor) cleanupDevContainerExecByID(ctx context.Context, workspaceFolder, execID string) error {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return err
	}
	listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	filter := "label=devcontainer.local_folder=" + workspaceFolder
	psCmd := exec.Command(dockerPath, "ps", "-q", "--filter", filter, "--filter", "status=running")
	psCmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	out, err := procutil.OutputWithContext(listCtx, psCmd)
	if err != nil {
		return err
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}

	var firstErr error
	for _, cid := range ids {
		killCtx, killCancel := context.WithTimeout(ctx, 10*time.Second)
		cmd := exec.Command(dockerPath, "exec", cid, "sh", "-c", devContainerCleanupExecScript, "_", execID)
		cmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
		runErr := procutil.RunWithContext(killCtx, cmd)
		killCancel()
		if runErr != nil && firstErr == nil {
			firstErr = runErr
		}
	}
	return firstErr
}

func (e *DevContainerExecutor) stopDevContainerByFolder(ctx context.Context, workDir string) error {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return err
	}
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	filter := "label=devcontainer.local_folder=" + workDir
	psCmd := exec.Command(dockerPath, "ps", "-q", "--filter", filter)
	psCmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	out, err := procutil.OutputWithContext(listCtx, psCmd)
	if err != nil {
		return err
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}

	stopCtx, stopCancel := context.WithTimeout(ctx, 30*time.Second)
	defer stopCancel()
	args := append([]string{"stop"}, ids...)
	stopCmd := exec.Command(dockerPath, args...)
	stopCmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	return procutil.RunWithContext(stopCtx, stopCmd)
}

// IsTracked reports whether folder currently has a tracked Dev Container entry.
func (e *DevContainerExecutor) IsTracked(folder string) bool {
	key := normalizeRepoKey(folder)
	if key == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.lastUsed[key]
	return ok
}

// Router selects DirectExecutor or DevContainerExecutor based on configuration and project files.
// In ModeAuto, once a repository is observed with .devcontainer/devcontainer.json (or has a
// tracked Dev Container), Router refuses to silently downgrade it to DirectExecutor if the
// config file later disappears.
type Router struct {
	defaultMode  Mode
	overrides    map[string]Mode
	direct       *DirectExecutor
	devContainer *DevContainerExecutor

	mu                     sync.Mutex
	knownDevContainerRepos map[string]struct{}
	knownDirectRepos       map[string]struct{}
}

// NewRouter creates a runtime Router.
func NewRouter(defaultMode Mode, overrides map[string]Mode, devContainerCLI string) *Router {
	if defaultMode == "" {
		defaultMode = ModeAuto
	}
	copied := make(map[string]Mode, len(overrides))
	for k, v := range overrides {
		copied[k] = v
	}
	return &Router{
		defaultMode:            defaultMode,
		overrides:              copied,
		direct:                 &DirectExecutor{},
		devContainer:           NewDevContainerExecutor(devContainerCLI),
		knownDevContainerRepos: make(map[string]struct{}),
		knownDirectRepos:       make(map[string]struct{}),
	}
}

// SetEnvFilter configures an optional config-aware environment filter applied to all
// DevContainer CLI invocations performed through this Router.
func (r *Router) SetEnvFilter(fn func([]string) []string) {
	if r == nil || r.devContainer == nil {
		return
	}
	r.devContainer.SetEnvFilter(fn)
}

// SetEnvFilterIfUnset configures fn on the underlying DevContainerExecutor only when
// no custom env filter has been registered yet.
func (r *Router) SetEnvFilterIfUnset(fn func([]string) []string) {
	if r == nil || r.devContainer == nil {
		return
	}
	r.devContainer.SetEnvFilterIfUnset(fn)
}

// IsDevContainerTracked reports whether repoRoot currently has a tracked running Dev Container.
func (r *Router) IsDevContainerTracked(repoRoot string) bool {
	if r == nil || r.devContainer == nil {
		return false
	}
	return r.devContainer.IsTracked(repoRoot)
}

func normalizeRepoKey(repoRoot string) string {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return ""
	}
	return filepath.Clean(trimmed)
}

func (r *Router) rememberDevContainerRepo(repoRoot string) {
	key := normalizeRepoKey(repoRoot)
	if key == "" {
		return
	}
	r.mu.Lock()
	//Why: Remove any prior direct-mode entry when a DevContainer is explicitly tracked/started
	// so subsequent ResolveChecked calls do not reject it as a silent upgrade.
	delete(r.knownDirectRepos, key)
	r.knownDevContainerRepos[key] = struct{}{}
	r.mu.Unlock()
}

// ResolveChecked selects the appropriate Executor for projectName and repoRoot, returning an
// error if ModeAuto detects that a previously-configured or tracked Dev Container repository
// has lost its .devcontainer/devcontainer.json (preventing silent downgrade to control-plane
// DirectExecutor).
func (r *Router) ResolveChecked(projectName, repoRoot string) (Executor, error) {
	mode := r.defaultMode
	if projectName != "" {
		if ov, ok := r.overrides[projectName]; ok {
			mode = ov
		}
	}

	switch mode {
	case ModeDirect:
		return r.direct, nil
	case ModeDevContainer:
		return r.devContainer, nil
	default:
		//Why: Hold r.mu across the single config observation, anti-upgrade/anti-downgrade
		// checks, and repo-set update so concurrent resolves during a config transition
		// cannot add the same repository to both knownDirectRepos and knownDevContainerRepos.
		key := normalizeRepoKey(repoRoot)
		r.mu.Lock()
		hasCfg := hasDevContainerConfig(repoRoot)
		if hasCfg {
			if mode == ModeAuto {
				if _, isDirect := r.knownDirectRepos[key]; key != "" && isDirect {
					r.mu.Unlock()
					slog.Warn("refusing silent upgrade from direct control-plane execution to DevContainer",
						"project", projectName,
						"repo_root", repoRoot,
					)
					return nil, fmt.Errorf("refusing silent upgrade from control-plane direct execution to DevContainer for %q: .devcontainer/devcontainer.json appeared mid-session after this repository was already resolved to direct execution; restart workspace-mcp or explicitly set runtime.overrides[%q]: devcontainer", projectName, projectName)
				}
			}
			if key != "" {
				r.knownDevContainerRepos[key] = struct{}{}
			}
			r.mu.Unlock()
			return r.devContainer, nil
		}
		_, isDev := r.knownDevContainerRepos[key]
		tracked := r.devContainer.IsTracked(repoRoot)
		if (key != "" && isDev) || tracked {
			r.mu.Unlock()
			slog.Warn("refusing silent downgrade from DevContainer to direct control-plane execution",
				"project", projectName,
				"repo_root", repoRoot,
			)
			return nil, fmt.Errorf("refusing silent downgrade from DevContainer to control-plane direct execution for %q: .devcontainer/devcontainer.json was previously present or a Dev Container is tracked, but the config file is now missing; restore .devcontainer/devcontainer.json or explicitly set runtime.overrides[%q]: direct", projectName, projectName)
		}
		if mode == ModeAuto && key != "" {
			r.knownDirectRepos[key] = struct{}{}
		}
		r.mu.Unlock()
		return r.direct, nil
	}
}

// Resolve selects the appropriate Executor for the canonical projectName (<host>/<owner>/<repo>)
// and repository root repoRoot. If an anti-downgrade condition is detected in ModeAuto, it
// fails closed by returning DevContainerExecutor rather than silently downgrading to direct.
func (r *Router) Resolve(projectName, repoRoot string) Executor {
	exec, err := r.ResolveChecked(projectName, repoRoot)
	if err != nil {
		return r.devContainer
	}
	return exec
}

// TouchDevContainerIfTracked refreshes the activity timestamp for repoRoot if it has a tracked Dev Container.
func (r *Router) TouchDevContainerIfTracked(repoRoot string) {
	if r == nil || r.devContainer == nil {
		return
	}
	r.devContainer.TouchIfTracked(repoRoot)
}

// MarkDevContainerTracked records repoRoot as an active tracked Dev Container for idle reclamation
// and anti-downgrade protection.
func (r *Router) MarkDevContainerTracked(repoRoot string) {
	r.rememberDevContainerRepo(repoRoot)
	r.devContainer.Touch(repoRoot)
}

// CleanupDevContainerExecution terminates any orphaned in-container processes belonging to execID
// inside the Dev Container for repoRoot.
func (r *Router) CleanupDevContainerExecution(ctx context.Context, repoRoot, execID string) error {
	return r.devContainer.CleanupExecution(ctx, repoRoot, execID)
}

// ReclaimIdleDevContainers triggers idle container reclamation on the underlying DevContainerExecutor,
// skipping repositories listed in activeFolders.
func (r *Router) ReclaimIdleDevContainers(ctx context.Context, idleTTL time.Duration, activeFolders map[string]struct{}) []string {
	return r.devContainer.ReclaimIdle(ctx, idleTTL, activeFolders)
}

func hasDevContainerConfig(repoRoot string) bool {
	if repoRoot == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(repoRoot, ".devcontainer", "devcontainer.json"))
	return err == nil && !info.IsDir()
}

const maxDevContainerLifecycleOutputBytes = 512 * 1024 // 512 KiB cap for sync devcontainer up/rebuild output

type boundedOutputBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedOutputBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func runBoundedCombinedOutput(ctx context.Context, cmd *exec.Cmd, limit int) (string, error) {
	b := &boundedOutputBuffer{limit: limit}
	cmd.Stdout = b
	cmd.Stderr = b
	err := procutil.RunWithContext(ctx, cmd)
	out := strings.TrimSpace(b.buf.String())
	if b.truncated {
		out += "... [output truncated]"
	}
	return out, err
}

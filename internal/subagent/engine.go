package subagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// RunMode distinguishes strict read-only code review from general write-capable task dispatch.
type RunMode string

const (
	// ModeReview enforces pi read-only built-in tools (--tools read,grep,find,ls), --no-session,
	// and (in docker mode) an ephemeral --read-only container mounting ONLY the target repo as :ro.
	ModeReview RunMode = "review"
	// ModeDispatch runs general-purpose coding tasks with optional session persistence/resume
	// and (in docker mode) a per-repo hardened container mounting ONLY the target repo as :rw.
	ModeDispatch RunMode = "dispatch"

	// ReadOnlyPiTools is the fixed read-only tool allowlist enforced for review_code and /v1/review.
	ReadOnlyPiTools = "read,grep,find,ls"

	maxCaptureBytes  = 4 * 1024 * 1024 // 4 MiB
	subagentRunIDEnv = "WORKSPACE_MCP_SUBAGENT_RUN_ID"
)

// RunRequest describes a single subagent execution request.
type RunRequest struct {
	Mode      RunMode
	WorkDir   string
	Prompt    string
	SessionID string
	Model     string
	Provider  string
	Timeout   time.Duration
	// ExtraEnv holds optional non-secret control-plane bridge env vars (only forwarded in ModeDispatch).
	ExtraEnv []string
	// ExtraArgs holds optional role-configured CLI arguments (only forwarded in ModeDispatch).
	ExtraArgs []string
	// WritablePaths holds role-effective relative path globs for Landlock direct-mode write confinement.
	WritablePaths []string
	// DeniedPaths holds role-effective denied relative path globs for Landlock/Docker confinement.
	DeniedPaths []string
	// EnforceScope forces Landlock confinement in local mode even when WritablePaths is empty (read-only role).
	EnforceScope bool
	// ExtraRWPaths holds additional trusted host directories (e.g. per-run 0700 DevContainer bridge socket dir)
	// allowed inside Landlock when EnforceScope is active.
	ExtraRWPaths []string
	// ExtraROExecPaths holds additional trusted read-only executable files/directories
	// (e.g. the dc-exec DevContainer bridge helper) allowed inside Landlock when EnforceScope is active.
	ExtraROExecPaths []string
}

// RunResult captures the structured outcome of a subagent execution.
type RunResult struct {
	ExitCode     int      `json:"exit_code"`
	FinalText    string   `json:"final_text"`
	SessionID    string   `json:"session_id,omitempty"`
	StopReason   string   `json:"stop_reason,omitempty"`
	ErrorMessage string   `json:"error_message,omitempty"`
	ToolCalls    []string `json:"tool_calls,omitempty"`
	RawOutput    string   `json:"raw_output,omitempty"`
	DurationMs   int64    `json:"duration_ms"`
	TimedOut     bool     `json:"timed_out"`
}

type managedContainer struct {
	name       string
	repoRoot   string
	running    bool
	activeRuns int
	lastUsed   time.Time
}

// Engine manages sideloaded subagent execution in either `docker` (DinD-managed container)
// or `direct` (local binary) mode with strict LLM API key isolation and output redaction.
type Engine struct {
	cfg           config.SubagentConfig
	runtime       string // "docker" or "direct"
	workspaceRoot string
	dockerBinary  string
	containerName string
	binary        string
	driver        AgentDriver
	output        *security.OutputProcessor

	apiKeyNames []string          // sorted env var names
	apiKeyVals  map[string]string // resolved at startup; never exposed to run_bash/run_python/DevContainer
	secrets     []string          // sorted longest-first for redaction

	diffReviewPrompt string
	fullReviewPrompt string

	runSeq atomic.Uint64

	// Lock ordering: always acquire containerMu before mu if both are needed.
	containerMu sync.Mutex
	mu          sync.Mutex
	containers  map[string]*managedContainer

	activeMu      sync.Mutex
	shuttingDown  bool
	activeSeq     uint64
	activeCancels map[uint64]context.CancelFunc
	activeWG      sync.WaitGroup
}

// NewEngine initializes the sideloaded subagent engine from config.
// Returns (nil, nil) when subagent.enabled is false.
func NewEngine(cfg config.SubagentConfig, workspaceRoot string, output *security.OutputProcessor) (*Engine, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	rt := strings.ToLower(strings.TrimSpace(cfg.Runtime))
	if rt == "" {
		rt = "docker"
	}
	dockerBin := strings.TrimSpace(cfg.DockerBinary)
	if dockerBin == "" {
		dockerBin = "docker"
	}
	containerName := strings.TrimSpace(cfg.Container.NamePrefix)
	if containerName == "" {
		containerName = "workspace-mcp-subagent-pi"
	}
	bin := strings.TrimSpace(cfg.Binary)
	if bin == "" {
		bin = "pi"
	}

	apiVals := make(map[string]string, len(cfg.APIKeyEnvs))
	secretSet := make(map[string]struct{}, len(cfg.APIKeyEnvs)*2)
	var apiNames []string
	seenNames := make(map[string]struct{}, len(cfg.APIKeyEnvs))
	for _, rawName := range cfg.APIKeyEnvs {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		if _, dup := seenNames[name]; dup {
			continue
		}
		seenNames[name] = struct{}{}
		val := strings.TrimSpace(os.Getenv(name))
		if val == "" {
			return nil, fmt.Errorf("subagent.api_key_envs entry %q is not set or empty", name)
		}
		apiNames = append(apiNames, name)
		apiVals[name] = val
		secretSet[val] = struct{}{}
		if esc := url.QueryEscape(val); esc != "" && esc != val {
			secretSet[esc] = struct{}{}
		}
	}
	sort.Strings(apiNames)

	secrets := make([]string, 0, len(secretSet))
	for s := range secretSet {
		secrets = append(secrets, s)
	}
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})

	if output == nil {
		output = security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"})
	}

	diffPrompt, err := resolveReviewPromptTemplate(cfg.ReviewPrompt, cfg.ReviewPromptFile, DefaultDiffReviewPrompt, "subagent.review_prompt_file")
	if err != nil {
		return nil, err
	}
	fullPrompt, err := resolveReviewPromptTemplate(cfg.FullReviewPrompt, cfg.FullReviewPromptFile, DefaultFullReviewPrompt, "subagent.full_review_prompt_file")
	if err != nil {
		return nil, err
	}

	return &Engine{
		cfg:              cfg,
		runtime:          rt,
		workspaceRoot:    strings.TrimSpace(workspaceRoot),
		dockerBinary:     dockerBin,
		containerName:    containerName,
		binary:           bin,
		driver:           NewPiDriver(bin),
		output:           output,
		apiKeyNames:      apiNames,
		apiKeyVals:       apiVals,
		secrets:          secrets,
		diffReviewPrompt: diffPrompt,
		fullReviewPrompt: fullPrompt,
		containers:       make(map[string]*managedContainer),
		activeCancels:    make(map[uint64]context.CancelFunc),
	}, nil
}

func (e *Engine) activeDriver() AgentDriver {
	if e != nil && e.driver != nil {
		return e.driver
	}
	bin := ""
	if e != nil {
		bin = e.binary
	}
	return NewPiDriver(bin)
}

// Driver returns the active AgentDriver configured on the engine (defaulting to PiDriver).
func (e *Engine) Driver() AgentDriver {
	if e == nil {
		return nil
	}
	return e.activeDriver()
}

// FormatSummary parses raw subagent output through the engine's active AgentDriver
// and renders a concise human- and agent-readable summary.
func (e *Engine) FormatSummary(raw []byte) string {
	if e == nil {
		return FormatSubagentSummary(raw)
	}
	return FormatParsedSummary(e.activeDriver().ParseOutput(raw))
}

// Config returns a copy of the engine's SubagentConfig.
func (e *Engine) Config() config.SubagentConfig {
	if e == nil {
		return config.SubagentConfig{}
	}
	return e.cfg
}

// Summary returns non-sensitive startup metadata for structured logging.
func (e *Engine) Summary() map[string]any {
	if e == nil {
		return map[string]any{"enabled": false}
	}
	return map[string]any{
		"enabled":             true,
		"backend":             e.cfg.Backend,
		"runtime":             e.runtime,
		"review_enabled":      e.cfg.ReviewEnabled,
		"dispatch_enabled":    e.cfg.DispatchEnabled,
		"review_http_enabled": e.cfg.ReviewHTTP.Enabled,
		"api_key_env_count":   len(e.apiKeyNames),
	}
}

// RedactMaxLen returns the byte length of the longest resolved LLM API key secret
// (or 0 when no secrets are configured), used by streaming log redactors to size
// their cross-chunk overlap buffer.
func (e *Engine) RedactMaxLen() int {
	if e == nil || len(e.secrets) == 0 {
		return 0
	}
	return len(e.secrets[0])
}

// RedactSecrets scrubs all resolved LLM API keys from raw bytes before output or log persistence.
func (e *Engine) RedactSecrets(raw []byte) []byte {
	if e == nil || len(e.secrets) == 0 || len(raw) == 0 {
		return raw
	}
	out := raw
	placeholder := []byte("[REDACTED]")
	for _, secret := range e.secrets {
		needle := []byte(secret)
		if bytes.Contains(out, needle) {
			out = bytes.ReplaceAll(out, needle, placeholder)
		}
	}
	return out
}

// RedactString scrubs all resolved LLM API keys from s.
func (e *Engine) RedactString(s string) string {
	if e == nil || len(e.secrets) == 0 || s == "" {
		return s
	}
	return string(e.RedactSecrets([]byte(s)))
}

func (e *Engine) driverBuildOptions(workDir string) DriverBuildOptions {
	return DriverBuildOptions{
		DefaultProvider: e.cfg.LLMProvider,
		DefaultModel:    e.cfg.Model,
		ReviewProvider:  e.cfg.ReviewLLMProvider,
		ReviewModel:     e.cfg.ReviewModel,
		SessionDir:      e.dispatchSessionDir(workDir),
	}
}

// BuildPiArgs constructs the non-interactive `pi` flag list for req.
// Retained for backward compatibility; delegates to PiDriver.BuildArgs.
func (e *Engine) BuildPiArgs(req RunRequest) ([]string, error) {
	return NewPiDriver(e.binary).BuildArgs(req, e.driverBuildOptions(req.WorkDir))
}

// PrepareCommand builds a PreparedCommand for req, enforcing strict read-only single-repo
// ephemeral containers for ModeReview and per-repo hardened containers for ModeDispatch.
// The prompt is piped via Cmd.Stdin, and only filtered base env plus configured API keys
// are exposed (never control-plane git/gh/tea credentials).
func (e *Engine) PrepareCommand(ctx context.Context, req RunRequest) (*PreparedCommand, error) {
	if e == nil {
		return nil, errors.New("subagent engine is not enabled")
	}
	//Why: Atomically admit PrepareCommand into activeWG under activeMu before preparing
	// commands or creating Docker containers so async callers (dispatch_subagent, review_code)
	// cannot race BeginShutdown()/Drain() or have containers deleted underneath active runs.
	releaseSlot, bindCancel, err := e.acquirePreparedRun()
	if err != nil {
		return nil, err
	}
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		releaseSlot()
		return nil, errors.New("subagent work_dir cannot be empty")
	}
	drv := e.activeDriver()
	driverArgs, err := drv.BuildArgs(req, e.driverBuildOptions(workDir))
	if err != nil {
		releaseSlot()
		return nil, err
	}

	baseEnv := e.output.FilterEnv(os.Environ())
	runID := fmt.Sprintf("r%d-%d", e.runSeq.Add(1), time.Now().UnixNano())

	//Why: Bind a lightweight context.CancelFunc into activeCancels instead of pc.Cancel
	// so CancelActiveRuns() never blocks on synchronous Docker CLI teardown, never races
	// cmd.Process before cmd.Start(), and causes cmd.Start() to fail closed if canceled early.
	runCtx, runCancel := context.WithCancel(ctx)

	var pc *PreparedCommand
	if e.runtime == "direct" {
		pc, err = e.prepareDirectCommand(runCtx, req, workDir, drv.Binary(), driverArgs, baseEnv, runID)
	} else {
		pc, err = e.prepareDockerCommand(runCtx, req, workDir, drv.Binary(), driverArgs, baseEnv, runID)
	}
	if err != nil {
		runCancel()
		releaseSlot()
		return nil, err
	}
	innerRelease := pc.Release
	if !bindCancel(runCancel) {
		runCancel()
		if innerRelease != nil {
			innerRelease()
		}
		releaseSlot()
		return nil, errors.New("subagent engine is shutting down")
	}
	var releaseOnce sync.Once
	pc.Release = func() {
		releaseOnce.Do(func() {
			runCancel()
			if innerRelease != nil {
				innerRelease()
			}
			releaseSlot()
		})
	}
	return pc, nil
}

// Run executes a subagent request synchronously (bounded by req.Timeout or configured timeouts),
// scrubs all resolved LLM API keys from captured output, and parses output via the active AgentDriver.
func (e *Engine) Run(ctx context.Context, req RunRequest) (*RunResult, error) {
	if e == nil {
		return nil, errors.New("subagent engine is not enabled")
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = e.cfg.DefaultTimeout.Duration
	}
	if e.cfg.MaxTimeout.Duration > 0 && timeout > e.cfg.MaxTimeout.Duration {
		timeout = e.cfg.MaxTimeout.Duration
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	unregisterRun, err := e.registerActiveRun(cancel)
	if err != nil {
		return nil, err
	}
	defer unregisterRun()

	prep, err := e.PrepareCommand(execCtx, req)
	if err != nil {
		return nil, err
	}
	defer prep.Release()

	cmd := prep.Cmd

	var stdoutBuf, stderrBuf boundedBuffer
	stdoutBuf.limit = maxCaptureBytes
	stderrBuf.limit = maxCaptureBytes
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	if err := execCtx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start subagent (%s): %w", e.runtime, err)
	}
	//Why: Pin the leader PID via pidfd inside prep's ReapGuard before spawning
	// cmd.Wait() so Cancel() can safely kill same-PGID descendants until ClosePin().
	pinned := prep.PinProcessGroup()
	defer prep.ClosePin()

	var leaderExited atomic.Bool
	waitDone := make(chan error, 1)
	go func() {
		if !pinned {
			if procutil.WaitBeforeReap(cmd) {
				//Why: Without a pidfd pin, quiesce any lingering same-PGID descendants
				// (including env-scrubbed children) while the leader is still an un-reaped
				// zombie before MarkReaped() + cmd.Wait() reaps it.
				prep.Cancel()
				leaderExited.Store(true)
				prep.MarkReaped()
			} else if procutil.OSProcessKillSafeAfterReap() {
				//Why: When WaitBeforeReap is unavailable on platforms with race-free
				// os.Process.Kill() (Windows HANDLE / Linux waitid), mark reaped before
				// cmd.Wait() so cancellation falls back to cmd.Process.Kill() safely.
				prep.MarkReaped()
			}
			//Why: On platforms without WaitBeforeReap and without race-free post-reap
			// os.Process.Kill() (e.g. Darwin/BSD kqueue failure or Solaris/AIX), leave
			// prep unmarked until cmd.Wait() returns so execCtx.Done() can still kill
			// a live child via prep.Cancel() instead of hanging until natural exit.
		}
		err := cmd.Wait()
		prep.MarkReaped()
		waitDone <- err
	}()

	var waitErr error
	canceled := false
	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		canceled = true
		prep.Cancel()
		//Why: Never call cmd.Process.Kill() after WaitBeforeReap confirmed leader exit
		// or on platforms without race-free post-reap os.Process.Kill (Darwin/BSD wait_unimp.go).
		if !pinned && !leaderExited.Load() && procutil.OSProcessKillSafeAfterReap() && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		waitErr = <-waitDone
	}
	// Always quiesce any lingering host/container processes on completion (idempotent).
	prep.Cancel()

	duration := time.Since(start)
	exitCode := procutil.ExtractExitCode(cmd, waitErr)
	//Why: Mirror procutil.WaitWithContext so a clean exit-0 (including ErrWaitDelay
	// after leader exit-0) racing execCtx deadline expiry is never misclassified as timed out.
	timedOut := canceled && errors.Is(execCtx.Err(), context.DeadlineExceeded) &&
		waitErr != nil && (!errors.Is(waitErr, exec.ErrWaitDelay) || exitCode != 0)

	cleanStdout := e.RedactSecrets(stdoutBuf.Bytes())
	cleanStderr := e.RedactSecrets(stderrBuf.Bytes())
	parsed := e.activeDriver().ParseOutput(cleanStdout)

	errMsg := parsed.ErrorMessage
	if errMsg == "" && exitCode != 0 && len(cleanStderr) > 0 {
		errMsg = strings.TrimSpace(string(cleanStderr))
	}

	rawCombined := strings.TrimSpace(string(cleanStdout))
	if len(cleanStderr) > 0 {
		if rawCombined != "" {
			rawCombined += "\n"
		}
		rawCombined += strings.TrimSpace(string(cleanStderr))
	}

	return &RunResult{
		ExitCode:     exitCode,
		FinalText:    parsed.FinalText,
		SessionID:    parsed.SessionID,
		StopReason:   parsed.StopReason,
		ErrorMessage: errMsg,
		ToolCalls:    parsed.ToolCalls,
		RawOutput:    rawCombined,
		DurationMs:   duration.Milliseconds(),
		TimedOut:     timedOut,
	}, nil
}

func (e *Engine) acquirePreparedRun() (func(), func(context.CancelFunc) bool, error) {
	e.activeMu.Lock()
	if e.shuttingDown {
		e.activeMu.Unlock()
		return nil, nil, errors.New("subagent engine is shutting down")
	}
	if e.activeCancels == nil {
		e.activeCancels = make(map[uint64]context.CancelFunc)
	}
	e.activeSeq++
	id := e.activeSeq
	e.activeWG.Add(1)
	e.activeMu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			e.activeMu.Lock()
			delete(e.activeCancels, id)
			e.activeMu.Unlock()
			e.activeWG.Done()
		})
	}
	bindCancel := func(fn context.CancelFunc) bool {
		e.activeMu.Lock()
		defer e.activeMu.Unlock()
		if e.shuttingDown {
			return false
		}
		if fn != nil {
			e.activeCancels[id] = fn
		}
		return true
	}
	return release, bindCancel, nil
}

func (e *Engine) registerActiveRun(cancel context.CancelFunc) (func(), error) {
	release, bindCancel, err := e.acquirePreparedRun()
	if err != nil {
		return nil, err
	}
	if !bindCancel(cancel) {
		release()
		return nil, errors.New("subagent engine is shutting down")
	}
	return release, nil
}

// Name returns the subsystem identifier for coordinated shutdown orchestration.
func (e *Engine) Name() string {
	return "subagent"
}

// BeginShutdown atomically seals the engine against new runs so subsequent Drain calls
// cannot race activeWG.Add(1) against activeWG.Wait().
func (e *Engine) BeginShutdown() {
	if e == nil {
		return
	}
	e.activeMu.Lock()
	e.shuttingDown = true
	e.activeMu.Unlock()
}

// CancelActiveRuns cancels all in-flight Engine.Run and PrepareCommand contexts
// without blocking on synchronous container teardown.
func (e *Engine) CancelActiveRuns() {
	if e == nil {
		return
	}
	e.activeMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(e.activeCancels))
	for _, fn := range e.activeCancels {
		cancels = append(cancels, fn)
	}
	e.activeMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// Drain seals the engine, cancels all in-flight synchronous runs, waits for them to
// exit within ctx, and removes any managed DinD containers respecting ctx.
// Returns true only when all active runs and container cleanups completed before ctx expired.
func (e *Engine) Drain(ctx context.Context) bool {
	if e == nil {
		return true
	}
	if ctx == nil {
		ctx = context.Background()
	}
	entryCanceled := ctx.Err() != nil
	e.BeginShutdown()
	e.CancelActiveRuns()

	done := make(chan struct{})
	go func() {
		e.activeWG.Wait()
		close(done)
	}()

	drained := false
	select {
	case <-done:
		drained = true
	case <-ctx.Done():
		drained = false
	}
	if !drained {
		if !entryCanceled && e.runtime == "docker" {
			//Why: When active runs time out during shutdown drain, perform a bounded best-effort
			// container cleanup so abandoned :rw DinD containers do not outlive the server process.
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = e.removeManagedContainers(cleanupCtx)
		}
		return false
	}
	if e.runtime != "docker" {
		return true
	}
	return e.removeManagedContainers(ctx)
}

// Shutdown cancels all in-flight runs, waits for their cleanup within a bounded timeout,
// and stops/removes all managed DinD dispatch subagent containers (if any).
func (e *Engine) Shutdown() {
	if e == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = e.Drain(ctx)
}

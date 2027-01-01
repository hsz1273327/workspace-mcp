package subagent

import (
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

	diffReviewPrompt        string
	fullReviewPrompt        string
	reviewGitMaxOutputBytes int // optional per-engine override for tests; defaults to defaultReviewGitMaxOutputBytes
	shardPathspecArgvBytes  int // optional per-engine override for tests; defaults to defaultShardPathspecArgvBytes

	runSeq atomic.Uint64

	// Lock ordering: always acquire containerSem (via lockContainers) before mu if both are needed.
	containerSemOnce sync.Once
	containerSem     chan struct{}
	mu               sync.Mutex
	containers       map[string]*managedContainer

	activeMu      sync.Mutex
	shuttingDown  bool
	activeSeq     uint64
	activeCount   int
	activeCancels map[uint64]context.CancelFunc
	activeZeroCh  chan struct{}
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
		containerSem:     make(chan struct{}, 1),
		containers:       make(map[string]*managedContainer),
		activeCancels:    make(map[uint64]context.CancelFunc),
	}, nil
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
	//Why: Backslash-doubled and \u005c-chain JSON-escaped secrets expand up to
	// security.JSONEscapeStreamOverlapFactor (21) bytes per ASCII byte at
	// security.MaxJSONEscapeDecodeDepth (4) layers; streamRedactor retains
	// JSONEscapeStreamOverlapFactor*longest-1 bytes to guard chunk boundaries
	// (recursive \u00XX-of-escape-syntax 6^k encodings are excluded by design).
	return len(e.secrets[0]) * security.JSONEscapeStreamOverlapFactor
}

// RedactSecrets scrubs all resolved LLM API keys (both literal and JSON-escaped
// forms such as \u005f) from raw bytes in a single pass before output or log persistence.
func (e *Engine) RedactSecrets(raw []byte) []byte {
	if e == nil || len(e.secrets) == 0 || len(raw) == 0 {
		return raw
	}
	return redactSecretsWithJSONEscapes(raw, e.secrets)
}

// RedactSecretsWithExtra scrubs all resolved LLM API keys plus any additional
// caller-supplied ephemeral secrets (such as a DevContainer bridge bearer token)
// in a single literal + JSON-escape-aware pass.
func (e *Engine) RedactSecretsWithExtra(raw []byte, extra ...string) []byte {
	if len(raw) == 0 {
		return raw
	}
	var base []string
	if e != nil {
		base = e.secrets
	}
	hasExtra := false
	for _, s := range extra {
		if s != "" {
			hasExtra = true
			break
		}
	}
	if !hasExtra {
		return e.RedactSecrets(raw)
	}
	merged := make([]string, 0, len(base)+len(extra))
	merged = append(merged, base...)
	for _, s := range extra {
		if s != "" {
			merged = append(merged, s)
		}
	}
	//Why: Sort longest-first so literal fast-path security.RedactValues matches
	// overlapping secrets deterministically, matching Engine.secrets ordering.
	sort.Slice(merged, func(i, j int) bool {
		if len(merged[i]) != len(merged[j]) {
			return len(merged[i]) > len(merged[j])
		}
		return merged[i] < merged[j]
	})
	return redactSecretsWithJSONEscapes(raw, merged)
}

// RedactString scrubs all resolved LLM API keys from s.
func (e *Engine) RedactString(s string) string {
	if e == nil || len(e.secrets) == 0 || s == "" {
		return s
	}
	return string(e.RedactSecrets([]byte(s)))
}

// PrepareCommand builds a PreparedCommand for req, enforcing strict read-only single-repo
// ephemeral containers for ModeReview and per-repo hardened containers for ModeDispatch.
// The prompt is piped via Cmd.Stdin, and only filtered base env plus configured API keys
// are exposed (never control-plane git/gh/tea credentials).
func (e *Engine) PrepareCommand(ctx context.Context, req RunRequest) (*PreparedCommand, error) {
	if e == nil {
		return nil, errors.New("subagent engine is not enabled")
	}
	//Why: Register a lightweight context.CancelFunc into activeCancels and activeWG under
	// activeMu BEFORE preparing commands or creating Docker containers so CancelActiveRuns()
	// immediately interrupts in-flight Docker prepare calls without blocking on CLI teardown
	// and cannot race BeginShutdown()/Drain().
	runCtx, runCancel := context.WithCancel(ctx)
	releaseSlot, err := e.registerActiveRun(runCancel)
	if err != nil {
		runCancel()
		return nil, err
	}
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		runCancel()
		releaseSlot()
		return nil, errors.New("subagent work_dir cannot be empty")
	}
	drv := e.activeDriver()
	driverArgs, err := drv.BuildArgs(req, e.driverBuildOptions(workDir))
	if err != nil {
		runCancel()
		releaseSlot()
		return nil, err
	}

	baseEnv := e.output.FilterEnv(os.Environ())
	runID := fmt.Sprintf("r%d-%d", e.runSeq.Add(1), time.Now().UnixNano())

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
	//Why: Re-check shuttingDown after prepare so a BeginShutdown() racing with prepare
	// completion fails closed and releases any acquired container slot before returning.
	if e.isShuttingDown() {
		runCancel()
		if innerRelease != nil {
			innerRelease()
		}
		releaseSlot()
		return nil, errors.New("subagent engine is shutting down")
	}
	//Why: Wire pc.Cmd.Cancel to pc.Cancel and return os.ErrProcessDone so os/exec's
	// watchCtx triggers full process-group and container-side teardown immediately when
	// runCtx is canceled (including on async BG runs) without injecting ctx.Err() over
	// a clean exit-0 that raced cancellation (preserving WaitWithContext's invariant).
	// os/exec guarantees Cancel is only invoked after cmd.Start() sets cmd.Process.
	if pc.Cmd != nil && pc.Cancel != nil {
		cancelFn := pc.Cancel
		pc.Cmd.Cancel = func() error {
			cancelFn()
			return os.ErrProcessDone
		}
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
	_ = prep.PinProcessGroup()
	defer prep.ClosePin()
	//Why: PinProcessGroup evaluates per-process kernel handle safety BEFORE opening
	// its own pidfd and requires an active Linux pidfd pin, so partial pidfd syscall
	// blocks never degrade to raw PID signaling after MarkReaped().
	safePostReapKill := prep.SafePostReapKill()

	var leaderExited atomic.Bool
	waitDone := make(chan error, 1)
	go func() {
		//Why: Always run WaitBeforeReap before cmd.Wait() (even when pidfd_open
		// succeeded), because Linux pidfd does not reserve numeric PID/PGID after reap.
		// Quiescing lingering same-PGID descendants while the leader is still an
		// un-reaped zombie guarantees zero PID-reuse races before MarkReaped().
		if procutil.WaitBeforeReap(cmd) {
			prep.Cancel()
			leaderExited.Store(true)
			prep.MarkReaped()
		} else if safePostReapKill {
			//Why: When WaitBeforeReap is unavailable on platforms with race-free
			// os.Process.Kill() (Windows HANDLE / Linux waitid), mark reaped before
			// cmd.Wait() so cancellation falls back to cmd.Process.Kill() safely.
			prep.MarkReaped()
		}
		//Why: On platforms without WaitBeforeReap and without race-free post-reap
		// os.Process.Kill() (e.g. Darwin/BSD kqueue failure or Solaris/AIX), leave
		// prep unmarked until cmd.Wait() returns so execCtx.Done() can still kill
		// a live child via prep.Cancel() instead of hanging until natural exit.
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
		if !leaderExited.Load() && safePostReapKill && cmd.Process != nil {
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
	//Why: Parse original raw stdout and redact decoded fields so multi-layer JSON
	// escapes (e.g. \\u005f -> \u005f -> _) cannot bypass redaction into FinalText
	// or /v1/review, while preserving "[REDACTED]" idempotently.
	parsed := e.redactParsedOutput(e.activeDriver().ParseOutput(stdoutBuf.Bytes()))

	errMsg := parsed.ErrorMessage
	//Why: Some subagent CLIs (e.g. pi on UND_ERR_SOCKET / UND_ERR_CONNECT_TIMEOUT)
	// log upstream transport errors to stderr and exit 0 with empty or abnormal output;
	// preserve redacted stderr whenever exit != 0, StopReason is non-stop, or FinalText is empty.
	if errMsg == "" && len(cleanStderr) > 0 &&
		(exitCode != 0 ||
			(parsed.EventCount > 0 && !strings.EqualFold(strings.TrimSpace(parsed.StopReason), "stop")) ||
			strings.TrimSpace(parsed.FinalText) == "") {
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

func (e *Engine) registerActiveRun(cancel context.CancelFunc) (func(), error) {
	e.activeMu.Lock()
	if e.shuttingDown {
		e.activeMu.Unlock()
		return nil, errors.New("subagent engine is shutting down")
	}
	if e.activeCancels == nil {
		e.activeCancels = make(map[uint64]context.CancelFunc)
	}
	e.activeSeq++
	id := e.activeSeq
	if cancel != nil {
		e.activeCancels[id] = cancel
	}
	e.activeCount++
	e.activeMu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			e.activeMu.Lock()
			delete(e.activeCancels, id)
			if e.activeCount > 0 {
				e.activeCount--
				if e.activeCount == 0 && e.activeZeroCh != nil {
					close(e.activeZeroCh)
					e.activeZeroCh = nil
				}
			}
			e.activeMu.Unlock()
		})
	}
	return release, nil
}

func (e *Engine) isShuttingDown() bool {
	e.activeMu.Lock()
	defer e.activeMu.Unlock()
	return e.shuttingDown
}

func (e *Engine) activeRunCount() int {
	e.activeMu.Lock()
	defer e.activeMu.Unlock()
	return e.activeCount
}

// Name returns the subsystem identifier for coordinated shutdown orchestration.
func (e *Engine) Name() string {
	return "subagent"
}

// BeginShutdown atomically seals the engine against new runs so subsequent Drain calls
// cannot race new registrations against activeZeroCh drain signaling.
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

// DrainDetailed seals the engine, cancels all in-flight runs, waits for them to exit
// within ctx, and removes any managed DinD containers respecting ctx.
// runsDrained reports whether all active runs finished before ctx expired;
// containersCleaned reports whether all managed containers were removed cleanly.
func (e *Engine) DrainDetailed(ctx context.Context) (runsDrained, containersCleaned bool) {
	if e == nil {
		return true, true
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.BeginShutdown()
	e.CancelActiveRuns()

	//Why: Wait directly on activeZeroCh under activeMu instead of spawning an
	// activeWG.Wait() goroutine that would leak if ctx expires before runs exit.
	e.activeMu.Lock()
	var zeroCh chan struct{}
	if e.activeCount == 0 {
		runsDrained = true
	} else {
		if e.activeZeroCh == nil {
			e.activeZeroCh = make(chan struct{})
		}
		zeroCh = e.activeZeroCh
	}
	e.activeMu.Unlock()

	if !runsDrained {
		select {
		case <-zeroCh:
			runsDrained = true
		case <-ctx.Done():
			//Why: Re-check activeRunCount so a run finishing at the exact instant ctx expires
			// is not misclassified as undrained (which would unnecessarily retain credentials).
			runsDrained = e.activeRunCount() == 0
		}
	}
	if !runsDrained {
		if e.runtime == "docker" {
			//Why: Whenever active runs fail to drain (including when the caller passed an
			// already-canceled ctx), perform a bounded best-effort container cleanup so abandoned
			// :rw DinD containers do not outlive the server process.
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			containersCleaned = e.removeManagedContainers(cleanupCtx)
		}
		return false, containersCleaned
	}
	if e.runtime != "docker" {
		return true, true
	}
	return true, e.removeManagedContainers(ctx)
}

// Drain seals the engine, cancels all in-flight runs, waits for them to exit within ctx,
// and removes any managed DinD containers respecting ctx.
// Returns true only when all active runs and container cleanups completed before ctx expired.
func (e *Engine) Drain(ctx context.Context) bool {
	runsDrained, containersCleaned := e.DrainDetailed(ctx)
	return runsDrained && containersCleaned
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

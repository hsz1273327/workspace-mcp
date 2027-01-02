package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	defaultHTTPDrainTimeout = 10 * time.Second
	//Why: Background task OnComplete hooks (such as PreparedReview.Cleanup's 15s
	// git worktree remove or role-policy rollback snapshots) can legitimately take
	// longer than 4s; align with subagent drain so healthy cleanups finish before exit.
	defaultTaskDrainTimeout     = 30 * time.Second
	defaultSubagentDrainTimeout = 30 * time.Second
)

// SharedResource represents an externally owned resource (such as ControlCredentials)
// torn down during Phase 4 in strict reverse registration order (LIFO).
type SharedResource struct {
	Name           string
	RequireDrained bool
	Close          func()
	CloseErr       func(ctx context.Context) error
}

// ShutdownResult summarizes the outcome of a 4-phase orchestrated shutdown.
type ShutdownResult struct {
	HTTPShutdownErr     error
	HTTPDrained         bool
	TasksDrained        bool
	SubagentRunsDrained bool
	ContainersCleaned   bool
	AllProcessesDrained bool
	ClosedResources     []string
	FailedResources     []string
	RetainedResources   []string
}

// ShutdownOrchestrator enforces a single centralized 4-phase shutdown lifecycle:
//
//   - Phase 1 (Stop Accepting): seal task/subagent runtimes (BeginShutdown), stop housekeeping,
//     and initiate HTTP server shutdown so listeners close before Phase 2 begins.
//   - Phase 2 (CancelActiveRuns): cancel all in-flight sync/BG/subagent runs so active HTTP
//     handlers unwind promptly while the HTTP server drains them.
//   - Phase 3 (Concurrent Bounded Drain): await HTTP drain, task.Manager drain, and
//     subagent.Engine drain concurrently within bounded contexts.
//   - Phase 4 (Reverse-Order Shared Resource Teardown): close registered shared resources in strict
//     LIFO order, gating RequireDrained resources (such as ControlCredentials) on AllProcessesDrained.
type ShutdownOrchestrator struct {
	Logger               *slog.Logger
	HTTPDrainTimeout     time.Duration
	TaskDrainTimeout     time.Duration
	SubagentDrainTimeout time.Duration

	mu              sync.Mutex
	once            sync.Once
	result          ShutdownResult
	stopAccepting   []func()
	cancelActive    []func()
	httpServers     []httpServerHook
	preDrain        []func()
	drainTasks      func(ctx context.Context) bool
	drainSubagent   func(ctx context.Context) (runsDrained, containersCleaned bool)
	sharedResources []SharedResource
}

type httpServerHook struct {
	shutdown func(ctx context.Context) error
	sealed   <-chan struct{}
}

// NewShutdownOrchestrator creates a 4-phase shutdown orchestrator with default bounded drain windows.
func NewShutdownOrchestrator(logger *slog.Logger) *ShutdownOrchestrator {
	if logger == nil {
		logger = slog.Default()
	}
	return &ShutdownOrchestrator{
		Logger:               logger,
		HTTPDrainTimeout:     defaultHTTPDrainTimeout,
		TaskDrainTimeout:     defaultTaskDrainTimeout,
		SubagentDrainTimeout: defaultSubagentDrainTimeout,
	}
}

// RegisterStopAccepting adds a Phase 1 hook that seals a subsystem against new work.
func (o *ShutdownOrchestrator) RegisterStopAccepting(fn func()) {
	if o == nil || fn == nil {
		return
	}
	o.mu.Lock()
	o.stopAccepting = append(o.stopAccepting, fn)
	o.mu.Unlock()
}

// RegisterCancelActive adds a Phase 2 non-blocking cancellation hook for in-flight runs.
func (o *ShutdownOrchestrator) RegisterCancelActive(fn func()) {
	if o == nil || fn == nil {
		return
	}
	o.mu.Lock()
	o.cancelActive = append(o.cancelActive, fn)
	o.mu.Unlock()
}

// RegisterPreDrain adds a hook executed after Phase 2 cancellation/HTTP shutdown and before
// Phase 3 concurrent drain (for example, awaiting non-blocking housekeeping exit).
func (o *ShutdownOrchestrator) RegisterPreDrain(fn func()) {
	if o == nil || fn == nil {
		return
	}
	o.mu.Lock()
	o.preDrain = append(o.preDrain, fn)
	o.mu.Unlock()
}

// SetHTTPShutdown configures the HTTP server shutdown hook (without an explicit listener-seal barrier).
func (o *ShutdownOrchestrator) SetHTTPShutdown(fn func(ctx context.Context) error) {
	o.SetHTTPShutdownWithSeal(fn, nil)
}

// SetHTTPShutdownWithSeal configures the HTTP server shutdown hook along with an optional
// sealed channel closed as soon as listeners stop accepting new connections in Phase 1.
// Calling SetHTTPShutdownWithSeal replaces any previously registered HTTP servers; use
// AddHTTPServer / WireHTTPServer when registering multiple listeners.
func (o *ShutdownOrchestrator) SetHTTPShutdownWithSeal(fn func(ctx context.Context) error, sealed <-chan struct{}) {
	if o == nil {
		return
	}
	o.mu.Lock()
	if fn == nil {
		o.httpServers = nil
	} else {
		o.httpServers = []httpServerHook{{shutdown: fn, sealed: sealed}}
	}
	o.mu.Unlock()
}

// AddHTTPServer appends a net/http.Server to Phase 1 listener sealing and Phase 3 drain.
func (o *ShutdownOrchestrator) AddHTTPServer(srv *http.Server) {
	if o == nil || srv == nil {
		return
	}
	sealed := make(chan struct{})
	var once sync.Once
	//Why: net/http invokes RegisterOnShutdown callbacks immediately after closing
	// listeners inside srv.Shutdown, giving Phase 1 a deterministic listener-sealed
	// barrier before Phase 2 cancels in-flight runs.
	srv.RegisterOnShutdown(func() { once.Do(func() { close(sealed) }) })
	o.mu.Lock()
	o.httpServers = append(o.httpServers, httpServerHook{shutdown: srv.Shutdown, sealed: sealed})
	o.mu.Unlock()
}

// SetHTTPServer wires a single net/http.Server into Phase 1 listener sealing and Phase 3 drain.
// It replaces any previously registered HTTP servers; use AddHTTPServer for multi-listener setups.
func (o *ShutdownOrchestrator) SetHTTPServer(srv *http.Server) {
	if o == nil || srv == nil {
		return
	}
	sealed := make(chan struct{})
	var once sync.Once
	//Why: net/http invokes RegisterOnShutdown callbacks immediately after closing
	// listeners inside srv.Shutdown, giving Phase 1 a deterministic listener-sealed
	// barrier before Phase 2 cancels in-flight runs.
	srv.RegisterOnShutdown(func() { once.Do(func() { close(sealed) }) })
	o.SetHTTPShutdownWithSeal(srv.Shutdown, sealed)
}

// WireHTTPServer configures srv with a cancellable BaseContext bound to Phase 2
// CancelActiveRuns, then registers srv for Phase 1 listener sealing and Phase 3 drain.
// Must be called before srv.Serve / srv.ListenAndServe.
func (o *ShutdownOrchestrator) WireHTTPServer(srv *http.Server) {
	if o == nil || srv == nil {
		return
	}
	prevBase := srv.BaseContext
	reqBaseCtx, cancelHTTPRequests := context.WithCancel(context.Background())
	//Why: http.Server.Shutdown does not cancel active request contexts; wiring a
	// cancellable BaseContext into Phase 2 ensures non-Manager HTTP handlers
	// (e.g., workspace GitStatus/ripgrep 15s, preview Redis 30s) unwind promptly
	// before Phase 3's bounded HTTP drain budget expires.
	srv.BaseContext = func(l net.Listener) context.Context {
		if prevBase != nil {
			if parent := prevBase(l); parent != nil {
				ctx, cancel := context.WithCancel(parent)
				stop := context.AfterFunc(reqBaseCtx, cancel)
				context.AfterFunc(ctx, func() {
					stop()
				})
				return ctx
			}
		}
		return reqBaseCtx
	}
	o.RegisterCancelActive(cancelHTTPRequests)
	o.AddHTTPServer(srv)
}

// SetTaskDrainer configures the Phase 3 task manager drain hook.
func (o *ShutdownOrchestrator) SetTaskDrainer(fn func(ctx context.Context) bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.drainTasks = fn
	o.mu.Unlock()
}

// SetSubagentDrainer configures the Phase 3 subagent engine drain hook.
func (o *ShutdownOrchestrator) SetSubagentDrainer(fn func(ctx context.Context) (runsDrained, containersCleaned bool)) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.drainSubagent = fn
	o.mu.Unlock()
}

// RegisterResource appends a shared resource to be closed in reverse (LIFO) order during Phase 4.
func (o *ShutdownOrchestrator) RegisterResource(res SharedResource) {
	if o == nil || (res.Close == nil && res.CloseErr == nil) {
		return
	}
	o.mu.Lock()
	o.sharedResources = append(o.sharedResources, res)
	o.mu.Unlock()
}

// Shutdown executes all 4 shutdown phases exactly once and returns the aggregated result.
func (o *ShutdownOrchestrator) Shutdown() ShutdownResult {
	return o.ShutdownContext(context.Background())
}

// ShutdownContext executes all 4 shutdown phases once under the caller-supplied parent
// context (bounding Phase 1/3 drain timeouts) and returns the aggregated result.
func (o *ShutdownOrchestrator) ShutdownContext(ctx context.Context) ShutdownResult {
	if o == nil {
		return ShutdownResult{TasksDrained: true, SubagentRunsDrained: true, ContainersCleaned: true, AllProcessesDrained: true}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	o.once.Do(func() {
		o.result = o.runShutdown(ctx)
	})
	return o.result
}

func (o *ShutdownOrchestrator) runShutdown(parentCtx context.Context) ShutdownResult {
	o.mu.Lock()
	stopFns := append([]func(){}, o.stopAccepting...)
	cancelFns := append([]func(){}, o.cancelActive...)
	httpHooks := append([]httpServerHook{}, o.httpServers...)
	preDrainFns := append([]func(){}, o.preDrain...)
	taskDrainFn := o.drainTasks
	subagentDrainFn := o.drainSubagent
	resources := append([]SharedResource{}, o.sharedResources...)
	httpTimeout := o.HTTPDrainTimeout
	taskTimeout := o.TaskDrainTimeout
	subagentTimeout := o.SubagentDrainTimeout
	logger := o.Logger
	o.mu.Unlock()

	if logger == nil {
		logger = slog.Default()
	}
	if httpTimeout <= 0 {
		httpTimeout = defaultHTTPDrainTimeout
	}
	if taskTimeout <= 0 {
		taskTimeout = defaultTaskDrainTimeout
	}
	if subagentTimeout <= 0 {
		subagentTimeout = defaultSubagentDrainTimeout
	}

	res := ShutdownResult{
		HTTPDrained:         true,
		TasksDrained:        true,
		SubagentRunsDrained: true,
		ContainersCleaned:   true,
	}

	// Phase 1: Stop accepting new work (seal runtimes, stop housekeeping, and close HTTP listeners).
	for _, fn := range stopFns {
		fn()
	}
	httpCtx, httpCancel, httpRuns, httpErrs := startHTTPShutdowns(parentCtx, httpTimeout, httpHooks, logger)
	if httpCancel != nil {
		defer httpCancel()
	}
	if len(httpErrs) > 0 {
		res.HTTPShutdownErr = errors.Join(httpErrs...)
		res.HTTPDrained = false
	}

	// Phase 2: Cancel active runs so in-flight HTTP handlers unwind promptly while HTTP drains.
	for _, fn := range cancelFns {
		fn()
	}

	// Wait for auxiliary loops (e.g., housekeeping) after active cancellation
	// so a mutex-blocked loop never delays Phase 2 while still finishing before Phase 3 drains.
	for _, fn := range preDrainFns {
		fn()
	}

	// Phase 3: Concurrent bounded drain across HTTP server, task manager, and subagent engine.
	//Why: Draining HTTP, taskMgr, and subagentEng concurrently avoids serializing their bounded
	// shutdown windows while still gating Phase 4 resource teardown on all three completing.
	var drainWG sync.WaitGroup
	if len(httpRuns) > 0 {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			if drainErr := drainHTTPShutdowns(httpCtx, httpRuns, logger); drainErr != nil {
				if res.HTTPShutdownErr != nil {
					res.HTTPShutdownErr = errors.Join(res.HTTPShutdownErr, drainErr)
				} else {
					res.HTTPShutdownErr = drainErr
				}
				res.HTTPDrained = false
			}
		}()
	}
	if taskDrainFn != nil {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			taskCtx, taskCancel := context.WithTimeout(parentCtx, taskTimeout)
			defer taskCancel()
			res.TasksDrained = taskDrainFn(taskCtx)
		}()
	}
	if subagentDrainFn != nil {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			subCtx, subCancel := context.WithTimeout(parentCtx, subagentTimeout)
			defer subCancel()
			runsDrained, containersCleaned := subagentDrainFn(subCtx)
			res.SubagentRunsDrained = runsDrained
			res.ContainersCleaned = containersCleaned
			if !containersCleaned {
				logger.Warn("some managed subagent docker containers could not be removed during shutdown drain")
			}
		}()
	}
	drainWG.Wait()

	//Why: Gate credential/resource cleanup on HTTP, task, and subagent process drain (but not
	// transient Docker container removal errors), so ephemeral askpass/gh/tea configs are never
	// removed while in-flight HTTP handlers or child processes may still be using them.
	res.AllProcessesDrained = res.HTTPDrained && res.TasksDrained && res.SubagentRunsDrained

	// Phase 4: Reverse-order (LIFO) shared resource teardown.
	// Share one bounded teardown budget across all CloseErr resources so N slow
	// closers cannot multiply shutdown latency to N * taskTimeout.
	var teardownCtx context.Context
	var teardownCancel context.CancelFunc
	for i := len(resources) - 1; i >= 0; i-- {
		r := resources[i]
		if r.RequireDrained && !res.AllProcessesDrained {
			res.RetainedResources = append(res.RetainedResources, r.Name)
			logger.Warn("retaining shared resource because shutdown drain did not complete for all active processes",
				"resource", r.Name,
			)
			continue
		}
		if r.CloseErr != nil {
			if teardownCtx == nil {
				teardownCtx, teardownCancel = context.WithTimeout(parentCtx, taskTimeout)
				defer teardownCancel()
			}
			err := r.CloseErr(teardownCtx)
			if err != nil {
				res.FailedResources = append(res.FailedResources, r.Name)
				logger.Warn("failed to close shared resource during shutdown", "resource", r.Name, "error", err)
				continue
			}
		} else {
			r.Close()
		}
		res.ClosedResources = append(res.ClosedResources, r.Name)
	}

	return res
}

type pendingHTTPShutdown struct {
	done     chan error
	sealed   <-chan struct{}
	finished bool
}

func startHTTPShutdowns(parentCtx context.Context, httpTimeout time.Duration, hooks []httpServerHook, logger *slog.Logger) (context.Context, context.CancelFunc, []*pendingHTTPShutdown, []error) {
	if len(hooks) == 0 {
		return nil, nil, nil, nil
	}
	httpCtx, httpCancel := context.WithTimeout(parentCtx, httpTimeout)
	runs := make([]*pendingHTTPShutdown, 0, len(hooks))
	for _, hook := range hooks {
		if hook.shutdown == nil {
			continue
		}
		run := &pendingHTTPShutdown{done: make(chan error, 1), sealed: hook.sealed}
		runs = append(runs, run)
		fn := hook.shutdown
		//Why: Start HTTP shutdown asynchronously in Phase 1 so listeners stop accepting
		// new connections BEFORE Phase 2 cancels in-flight runs, while in-flight HTTP
		// handlers drain concurrently with task/subagent drain in Phase 3.
		go func() {
			run.done <- fn(httpCtx)
		}()
	}
	var errs []error
	for _, run := range runs {
		if run.sealed == nil {
			continue
		}
		select {
		case <-run.sealed:
		case err := <-run.done:
			run.finished = true
			if err != nil {
				errs = append(errs, err)
				logger.Error("http server shutdown error", "error", err)
			}
		case <-httpCtx.Done():
		}
	}
	return httpCtx, httpCancel, runs, errs
}

func drainHTTPShutdowns(httpCtx context.Context, runs []*pendingHTTPShutdown, logger *slog.Logger) error {
	var errs []error
	for _, run := range runs {
		if run.finished {
			continue
		}
		//Why: Bound Phase 3 waiting on httpCtx.Done() so a custom HTTP shutdown hook
		// that ignores its context cannot hang process exit indefinitely.
		select {
		case err := <-run.done:
			if err != nil {
				errs = append(errs, err)
				logger.Error("http server shutdown error", "error", err)
			}
		case <-httpCtx.Done():
			select {
			case err := <-run.done:
				if err != nil {
					errs = append(errs, err)
					logger.Error("http server shutdown error", "error", err)
				}
			default:
				errs = append(errs, httpCtx.Err())
				logger.Warn("http server shutdown timed out", "error", httpCtx.Err())
			}
		}
	}
	return errors.Join(errs...)
}

// waitDoneWithTimeout awaits done up to timeout without leaking a timer.
func waitDoneWithTimeout(logger *slog.Logger, name string, done <-chan struct{}, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logger.Warn("timed out waiting for " + name + " to exit during shutdown")
	}
}

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newDiscardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestShutdownOrchestratorFourPhaseOrderingAndConcurrentDrain(t *testing.T) {
	orch := NewShutdownOrchestrator(newDiscardLogger())
	orch.HTTPDrainTimeout = 2 * time.Second
	orch.TaskDrainTimeout = 2 * time.Second
	orch.SubagentDrainTimeout = 2 * time.Second

	var (
		mu     sync.Mutex
		events []string
	)
	record := func(e string) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	// Phase 1
	orch.RegisterStopAccepting(func() { record("phase1:stop_task") })
	orch.RegisterStopAccepting(func() { record("phase1:stop_subagent") })
	orch.RegisterStopAccepting(func() { record("phase1:stop_housekeeping") })

	// Phase 1 HTTP listener seal + Phase 2 cancel + Phase 3 HTTP drain
	httpSealed := make(chan struct{})
	cancelSeen := make(chan struct{})
	orch.SetHTTPShutdownWithSeal(func(ctx context.Context) error {
		record("phase1:http_seal")
		close(httpSealed)
		select {
		case <-cancelSeen:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, httpSealed)

	// Phase 2
	orch.RegisterCancelActive(func() { record("phase2:cancel_task") })
	orch.RegisterCancelActive(func() {
		record("phase2:cancel_subagent")
		close(cancelSeen)
	})
	orch.RegisterPreDrain(func() { record("pre_drain:housekeeping_wait") })

	// Phase 3: prove task drain and subagent drain run concurrently via mutual rendezvous.
	taskEntered := make(chan struct{})
	subEntered := make(chan struct{})
	orch.SetTaskDrainer(func(ctx context.Context) bool {
		close(taskEntered)
		select {
		case <-subEntered:
			record("phase3:drain")
			return true
		case <-ctx.Done():
			return false
		}
	})
	orch.SetSubagentDrainer(func(ctx context.Context) (bool, bool) {
		close(subEntered)
		select {
		case <-taskEntered:
			record("phase3:drain")
			return true, true
		case <-ctx.Done():
			return false, false
		}
	})

	// Phase 4: reverse-order (LIFO) teardown
	orch.RegisterResource(SharedResource{
		Name:           "control_credentials",
		RequireDrained: true,
		Close:          func() { record("phase4:close_creds") },
	})
	orch.RegisterResource(SharedResource{
		Name:           "secondary_resource",
		RequireDrained: false,
		Close:          func() { record("phase4:close_secondary") },
	})

	res := orch.Shutdown()
	if !res.AllProcessesDrained || !res.TasksDrained || !res.SubagentRunsDrained || !res.ContainersCleaned {
		t.Fatalf("expected clean concurrent drain, got %+v", res)
	}
	wantEvents := []string{
		"phase1:stop_task",
		"phase1:stop_subagent",
		"phase1:stop_housekeeping",
		"phase1:http_seal",
		"phase2:cancel_task",
		"phase2:cancel_subagent",
		"pre_drain:housekeeping_wait",
		"phase3:drain",
		"phase3:drain",
		"phase4:close_secondary",
		"phase4:close_creds",
	}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("unexpected phase order:\ngot:  %v\nwant: %v", events, wantEvents)
	}
	wantClosed := []string{"secondary_resource", "control_credentials"}
	if !reflect.DeepEqual(res.ClosedResources, wantClosed) {
		t.Fatalf("expected LIFO closed resources %v, got %v", wantClosed, res.ClosedResources)
	}
}

func TestShutdownOrchestratorRetainsRequireDrainedResourcesOnPartialDrain(t *testing.T) {
	orch := NewShutdownOrchestrator(newDiscardLogger())
	orch.SetTaskDrainer(func(_ context.Context) bool { return false })
	orch.SetSubagentDrainer(func(_ context.Context) (bool, bool) { return true, true })

	var credsClosed, otherClosed atomic.Bool
	orch.RegisterResource(SharedResource{
		Name:           "control_credentials",
		RequireDrained: true,
		Close:          func() { credsClosed.Store(true) },
	})
	orch.RegisterResource(SharedResource{
		Name:           "unconditional_handle",
		RequireDrained: false,
		Close:          func() { otherClosed.Store(true) },
	})

	res := orch.Shutdown()
	if res.AllProcessesDrained {
		t.Fatal("expected AllProcessesDrained=false when task drain returned false")
	}
	if credsClosed.Load() {
		t.Fatal("expected RequireDrained resource control_credentials to be retained when drain is incomplete")
	}
	if !otherClosed.Load() {
		t.Fatal("expected unconditional resource to still be closed")
	}
	if !reflect.DeepEqual(res.RetainedResources, []string{"control_credentials"}) {
		t.Fatalf("unexpected retained resources: %v", res.RetainedResources)
	}

	// Container cleanup failure alone (with all processes drained) must NOT retain credentials.
	orch2 := NewShutdownOrchestrator(newDiscardLogger())
	orch2.SetTaskDrainer(func(_ context.Context) bool { return true })
	orch2.SetSubagentDrainer(func(_ context.Context) (bool, bool) { return true, false })
	var credsClosed2 atomic.Bool
	orch2.RegisterResource(SharedResource{
		Name:           "control_credentials",
		RequireDrained: true,
		Close:          func() { credsClosed2.Store(true) },
	})
	res2 := orch2.Shutdown()
	if !res2.AllProcessesDrained || res2.ContainersCleaned {
		t.Fatalf("unexpected drain flags: %+v", res2)
	}
	if !credsClosed2.Load() {
		t.Fatal("expected control_credentials to close when all active processes drained despite container cleanup warning")
	}
}

func TestShutdownOrchestratorIdempotentOnce(t *testing.T) {
	orch := NewShutdownOrchestrator(newDiscardLogger())
	var calls atomic.Int32
	orch.RegisterStopAccepting(func() { calls.Add(1) })
	orch.RegisterResource(SharedResource{
		Name:  "res",
		Close: func() { calls.Add(1) },
	})

	r1 := orch.Shutdown()
	r2 := orch.Shutdown()
	if calls.Load() != 2 {
		t.Fatalf("expected Shutdown hooks to execute once total (2 calls), got %d", calls.Load())
	}
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("expected identical ShutdownResult across calls: %+v vs %+v", r1, r2)
	}
}

func TestShutdownOrchestratorRetainsRequireDrainedResourcesOnHTTPShutdownError(t *testing.T) {
	orch := NewShutdownOrchestrator(newDiscardLogger())
	httpErr := errors.New("http drain timed out")
	orch.SetHTTPShutdown(func(_ context.Context) error { return httpErr })
	orch.SetTaskDrainer(func(_ context.Context) bool { return true })
	orch.SetSubagentDrainer(func(_ context.Context) (bool, bool) { return true, true })

	var credsClosed, otherClosed atomic.Bool
	orch.RegisterResource(SharedResource{
		Name:           "control_credentials",
		RequireDrained: true,
		Close:          func() { credsClosed.Store(true) },
	})
	orch.RegisterResource(SharedResource{
		Name:           "unconditional_handle",
		RequireDrained: false,
		Close:          func() { otherClosed.Store(true) },
	})

	res := orch.Shutdown()
	if !errors.Is(res.HTTPShutdownErr, httpErr) {
		t.Fatalf("expected HTTPShutdownErr=%v, got %v", httpErr, res.HTTPShutdownErr)
	}
	if res.HTTPDrained {
		t.Fatal("expected HTTPDrained=false when httpFn returns an error")
	}
	if res.AllProcessesDrained {
		t.Fatal("expected AllProcessesDrained=false when HTTP drain fails")
	}
	if credsClosed.Load() {
		t.Fatal("expected control_credentials to be retained when HTTP drain fails")
	}
	if !otherClosed.Load() {
		t.Fatal("expected unconditional resource to still close when HTTP drain fails")
	}
	if !reflect.DeepEqual(res.RetainedResources, []string{"control_credentials"}) {
		t.Fatalf("unexpected retained resources: %v", res.RetainedResources)
	}
}

func TestShutdownOrchestratorSetHTTPServerSealsBeforeCancelAndDrains(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	reqStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(reqStarted)
			<-releaseHandler
			w.WriteHeader(http.StatusOK)
		}),
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ln)
	}()

	reqDone := make(chan error, 1)
	go func() {
		resp, reqErr := http.Get("http://" + ln.Addr().String() + "/slow")
		if resp != nil {
			_ = resp.Body.Close()
		}
		reqDone <- reqErr
	}()
	<-reqStarted

	orch := NewShutdownOrchestrator(newDiscardLogger())
	orch.HTTPDrainTimeout = 3 * time.Second
	orch.SetHTTPServer(srv)

	var dialErrDuringCancel error
	orch.RegisterCancelActive(func() {
		conn, dErr := net.DialTimeout("tcp", ln.Addr().String(), 200*time.Millisecond)
		if conn != nil {
			_ = conn.Close()
		}
		dialErrDuringCancel = dErr
		close(releaseHandler)
	})

	res := orch.Shutdown()
	if dialErrDuringCancel == nil {
		t.Fatal("expected HTTP listener to already be sealed in Phase 1 before Phase 2 CancelActiveRuns")
	}
	if !res.HTTPDrained || res.HTTPShutdownErr != nil || !res.AllProcessesDrained {
		t.Fatalf("expected clean HTTP drain after Phase 2 cancel unwound handler, got %+v", res)
	}
	if reqErr := <-reqDone; reqErr != nil {
		t.Fatalf("expected in-flight HTTP request to finish cleanly during drain, got %v", reqErr)
	}
	<-serveDone
}

func TestShutdownOrchestratorDefaultTaskDrainTimeoutAndContextBound(t *testing.T) {
	orch := NewShutdownOrchestrator(newDiscardLogger())
	if orch.TaskDrainTimeout != 30*time.Second {
		t.Fatalf("default TaskDrainTimeout = %v, want 30s", orch.TaskDrainTimeout)
	}

	// Parent context deadline must bound slow drain hooks and retain RequireDrained resources.
	orchBounded := NewShutdownOrchestrator(newDiscardLogger())
	orchBounded.SetTaskDrainer(func(ctx context.Context) bool {
		<-ctx.Done()
		return false
	})
	orchBounded.SetSubagentDrainer(func(_ context.Context) (bool, bool) { return true, true })
	var credsClosed atomic.Bool
	orchBounded.RegisterResource(SharedResource{
		Name:           "control_credentials",
		RequireDrained: true,
		Close:          func() { credsClosed.Store(true) },
	})

	parentCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := orchBounded.ShutdownContext(parentCtx)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ShutdownContext ignored parent deadline and ran for %v", elapsed)
	}
	if res.TasksDrained || res.AllProcessesDrained {
		t.Fatalf("expected bounded drain failure, got %+v", res)
	}
	if credsClosed.Load() {
		t.Fatal("expected control_credentials to be retained when parent context expired during drain")
	}

	// Healthy drain hook completing within budget closes RequireDrained resources.
	orchOK := NewShutdownOrchestrator(newDiscardLogger())
	orchOK.SetTaskDrainer(func(_ context.Context) bool {
		time.Sleep(50 * time.Millisecond)
		return true
	})
	orchOK.SetSubagentDrainer(func(_ context.Context) (bool, bool) { return true, true })
	var okCredsClosed atomic.Bool
	orchOK.RegisterResource(SharedResource{
		Name:           "control_credentials",
		RequireDrained: true,
		Close:          func() { okCredsClosed.Store(true) },
	})
	resOK := orchOK.ShutdownContext(context.Background())
	if !resOK.TasksDrained || !resOK.AllProcessesDrained || !okCredsClosed.Load() {
		t.Fatalf("expected clean drain and credential cleanup, got res=%+v closed=%v", resOK, okCredsClosed.Load())
	}
}

package main

import (
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestR12WireHTTPServerCancelsUnregisteredHandlerContextInPhase2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	reqStarted := make(chan struct{})
	var ctxCanceled atomic.Bool
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(reqStarted)
			// Simulate a slow unregistered read-only handler (e.g. 15s GitStatus/rg or 30s preview Redis).
			select {
			case <-r.Context().Done():
				ctxCanceled.Store(true)
				w.WriteHeader(http.StatusServiceUnavailable)
			case <-time.After(15 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		}),
	}

	orch := NewShutdownOrchestrator(newDiscardLogger())
	orch.HTTPDrainTimeout = 500 * time.Millisecond
	orch.WireHTTPServer(srv)

	var credsClosed atomic.Bool
	orch.RegisterResource(SharedResource{
		Name:           "control_credentials",
		RequireDrained: true,
		Close:          func() { credsClosed.Store(true) },
	})

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ln)
	}()

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		resp, _ := http.Get("http://" + ln.Addr().String() + "/slow-unregistered")
		if resp != nil {
			_ = resp.Body.Close()
		}
	}()
	<-reqStarted

	res := orch.Shutdown()
	<-reqDone
	<-serveDone

	if !ctxCanceled.Load() {
		t.Fatal("expected Phase 2 to cancel unregistered HTTP handler request context")
	}
	if !res.HTTPDrained || !res.AllProcessesDrained || !credsClosed.Load() {
		t.Fatalf("expected clean drain and credential close after Phase 2 HTTP cancel, got %+v credsClosed=%v", res, credsClosed.Load())
	}
}

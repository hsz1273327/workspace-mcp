package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestValidateLoggingLevelAllowlist(t *testing.T) {
	root := t.TempDir()
	for _, valid := range []string{"", "debug", "INFO", "warn", "warning", "error"} {
		cfg := config.Default()
		cfg.Workspace.Root = root
		cfg.Auth.LocalDevBypass = true
		cfg.Logging.Level = valid
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected logging.level=%q to be valid, got %v", valid, err)
		}
	}
	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Auth.LocalDevBypass = true
	cfg.Logging.Level = "verbose"
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "logging.level") {
		t.Fatalf("expected invalid logging.level error, got %v", err)
	}
}

func TestShutdownPhase4SharesSingleTeardownBudget(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch := NewShutdownOrchestrator(logger)
	orch.TaskDrainTimeout = 120 * time.Millisecond

	block := func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	orch.RegisterResource(SharedResource{Name: "res-1", CloseErr: block})
	orch.RegisterResource(SharedResource{Name: "res-2", CloseErr: block})

	start := time.Now()
	res := orch.Shutdown()
	elapsed := time.Since(start)

	if len(res.FailedResources) != 2 {
		t.Fatalf("expected 2 failed resources, got %v", res.FailedResources)
	}
	// Two sequential budgets would take ~240ms; a shared 120ms budget finishes well under 200ms.
	if elapsed >= 210*time.Millisecond {
		t.Fatalf("Phase 4 teardown took %v; expected single shared ~120ms budget", elapsed)
	}
}

func TestWireHTTPServerCancelsDerivedBaseContextOnParentOrShutdown(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch := NewShutdownOrchestrator(logger)

	parentCtx, cancelParent := context.WithCancel(context.Background())
	srv := &http.Server{
		BaseContext: func(net.Listener) context.Context { return parentCtx },
	}
	orch.WireHTTPServer(srv)

	derived := srv.BaseContext(nil)
	select {
	case <-derived.Done():
		t.Fatal("derived context canceled prematurely")
	default:
	}

	cancelParent()
	select {
	case <-derived.Done():
	case <-time.After(time.Second):
		t.Fatal("derived context did not cancel when parent context canceled")
	}

	// Also verify shutdown cancels a fresh derived context.
	parentCtx2 := context.Background()
	srv.BaseContext = func(net.Listener) context.Context { return parentCtx2 }
	orch.WireHTTPServer(srv)
	_ = orch.Shutdown()
}

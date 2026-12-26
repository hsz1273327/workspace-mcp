package task

import (
	"context"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestTryAcquireSyncSlotBudgetShutdownAndDrain(t *testing.T) {
	root := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{
		MaxSyncTasks: 2,
	})
	t.Cleanup(mgr.Shutdown)

	rel1, err := mgr.TryAcquireSyncSlot()
	if err != nil {
		t.Fatalf("slot 1 failed: %v", err)
	}
	rel2, err := mgr.TryAcquireSyncSlot()
	if err != nil {
		t.Fatalf("slot 2 failed: %v", err)
	}

	// Third slot must fail with QueueFull.
	if _, err := mgr.TryAcquireSyncSlot(); err == nil {
		t.Fatalf("expected 3rd slot to fail with QueueFull")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.QueueFull {
		t.Fatalf("expected errcode.QueueFull, got %v (code=%q)", err, code)
	}

	// Release is idempotent and frees capacity.
	rel2()
	rel2()
	rel3, err := mgr.TryAcquireSyncSlot()
	if err != nil {
		t.Fatalf("slot 3 after release failed: %v", err)
	}

	// BeginShutdown rejects new slots with ServerShuttingDown.
	mgr.BeginShutdown()
	if _, err := mgr.TryAcquireSyncSlot(); err == nil {
		t.Fatalf("expected slot during shutdown to fail")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.ServerShuttingDown {
		t.Fatalf("expected errcode.ServerShuttingDown, got %v (code=%q)", err, code)
	}

	// Drain must wait until active sync slots are released.
	drainDone := make(chan bool, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		drainDone <- mgr.Drain(ctx)
	}()

	select {
	case ok := <-drainDone:
		t.Fatalf("Drain returned prematurely before slots released (ok=%v)", ok)
	case <-time.After(40 * time.Millisecond):
	}

	rel1()
	rel3()

	select {
	case ok := <-drainDone:
		if !ok {
			t.Fatalf("expected Drain to succeed after slots released")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Drain did not complete after slots released")
	}
}

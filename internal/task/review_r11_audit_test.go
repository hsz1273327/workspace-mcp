package task

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	wruntime "github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestR11FetchPRMetadataFailsClosedOnInvalidJSONAndTruncation(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "owner", "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	binDir := t.TempDir()
	modeFile := filepath.Join(binDir, "mode")
	fakeGH := filepath.Join(binDir, "gh")
	script := `#!/bin/sh
MODE=$(cat "` + modeFile + `")
if [ "$MODE" = "invalid_json" ]; then
  echo "warning: Closes #1 non-json output"
  exit 0
fi
if [ "$MODE" = "truncated" ]; then
  printf '{"title":"PR","body":"%0200d","headRefName":"feature/test"}\n' 0
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeGH, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/owner/repo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := wruntime.NewRouter(wruntime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(t.TempDir(), 64, nil)
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow = ForgeWorkflowPolicy{
		PRGateEnabled:  true,
		ExemptPrefixes: []string{"doc/"},
	}
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         cp,
	})

	// Case 1: Invalid JSON with deceptive "Closes #1" text MUST fail closed.
	if err := os.WriteFile(modeFile, []byte("invalid_json"), 0o600); err != nil {
		t.Fatalf("write mode invalid_json: %v", err)
	}
	_, _, _, err = mgr.fetchPRMetadata(context.Background(), "github.com/owner/repo", repoDir, ForgePlatformGitHub, 42)
	if err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatalf("expected invalid JSON error from fetchPRMetadata, got: %v", err)
	}

	// Case 2: Truncated JSON output MUST fail closed.
	if err := os.WriteFile(modeFile, []byte("truncated"), 0o600); err != nil {
		t.Fatalf("write mode truncated: %v", err)
	}
	_, _, _, err = mgr.fetchPRMetadata(context.Background(), "github.com/owner/repo", repoDir, ForgePlatformGitHub, 42)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated error from fetchPRMetadata, got: %v", err)
	}
}

func TestR11ManagerDrainNoGoroutineLeakOnTimeout(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := wruntime.NewRouter(wruntime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, router, outProc, Limits{})

	// Hold all four drain counters open to force repeated Drain timeouts.
	mgr.syncWG.Add(1)
	mgr.pendingBGWG.Add(1)
	mgr.bgWG.Add(1)
	mgr.notifyWG.Add(1)
	t.Cleanup(func() {
		mgr.syncWG.Done()
		mgr.pendingBGWG.Done()
		mgr.bgWG.Done()
		mgr.notifyWG.Done()
	})

	goruntime.GC()
	time.Sleep(10 * time.Millisecond)
	before := goruntime.NumGoroutine()

	const iterations = 12
	for i := 0; i < iterations; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		drained := mgr.Drain(ctx)
		cancel()
		if drained {
			t.Fatalf("iteration %d: expected Drain to return false while counters are held", i)
		}
	}

	goruntime.GC()
	time.Sleep(20 * time.Millisecond)
	after := goruntime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("expected no leaked Drain waiter goroutines across %d timeouts: before=%d after=%d", iterations, before, after)
	}
}

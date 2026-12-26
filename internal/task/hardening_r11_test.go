package task

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReserveSyncSlot_BlocksConcurrentSyncAndBGTasks(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 65536, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})

	release, busy, err := mgr.reserveSyncSlot(repoRoot)
	if err != nil || busy {
		t.Fatalf("reserveSyncSlot failed: busy=%v err=%v", busy, err)
	}

	// Concurrent synchronous command must be rejected while sync lifecycle slot is held.
	if _, syncErr := mgr.beginSyncActivity(repoRoot); syncErr == nil || !strings.Contains(syncErr.Error(), "lifecycle") {
		t.Fatalf("expected beginSyncActivity to be blocked by active lifecycle, got: %v", syncErr)
	}

	// Concurrent background task must also be rejected while sync lifecycle slot is held.
	if _, bgErr := mgr.StartBG("github.com/org/repo", "github.com/org/repo", "echo hi", 5*time.Second); bgErr == nil || !strings.Contains(bgErr.Error(), "lifecycle") {
		t.Fatalf("expected StartBG to be blocked by active lifecycle, got: %v", bgErr)
	}

	// Idempotent release clears both activeSync and activeLifecycle.
	release()
	release()

	syncRelease, syncErr := mgr.beginSyncActivity(repoRoot)
	if syncErr != nil {
		t.Fatalf("expected beginSyncActivity to succeed after release, got: %v", syncErr)
	}
	syncRelease()
}

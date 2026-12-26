package task

import (
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound35_BeginRepoWriteActivityFailsClosedOnInvalidPath(t *testing.T) {
	guard, err := security.NewPathGuard(t.TempDir(), config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, nil, nil, Limits{})
	defer mgr.Shutdown()

	if _, err := mgr.BeginRepoWriteActivity("../outside"); err == nil {
		t.Fatal("expected BeginRepoWriteActivity to fail closed on traversal path")
	}
	if _, err := mgr.BeginRepoWriteActivity("github.com/only-two-segments"); err == nil {
		t.Fatal("expected BeginRepoWriteActivity to fail closed on non-project path")
	}
}

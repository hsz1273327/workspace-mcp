package task

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound33_ShellGuardFailsClosedPastMaxDepth(t *testing.T) {
	// 9 nested eval wrappers exceed maxShellGuardDepth (8) and must fail closed.
	script := strings.Repeat("eval ", 9) + "gh auth status"
	if fb, blocked := detectForbiddenShellCLI(script); !blocked {
		t.Fatalf("expected 9-deep nested eval to fail closed, got blocked=false")
	} else if fb == "" {
		t.Fatalf("expected non-empty forbidden reason")
	}
}

func TestRound33_HasActiveDockerWorkloadChecksSyncAndNilRouterSafe(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	// Nil router must not panic on BeginRepoWriteActivity release or TouchActivity.
	mgr := NewManager(guard, nil, nil, Limits{})
	defer mgr.Shutdown()

	release, err := mgr.BeginRepoWriteActivity("github.com/org/repo")
	if err != nil {
		t.Fatalf("BeginRepoWriteActivity: %v", err)
	}
	if busy, reason := mgr.hasActiveDockerWorkload(); !busy {
		t.Fatalf("expected hasActiveDockerWorkload=true while activeSync slot is held (reason=%q)", reason)
	}
	release()
	mgr.TouchActivity("github.com/org/repo")

	if busy, reason := mgr.hasActiveDockerWorkload(); busy {
		t.Fatalf("expected hasActiveDockerWorkload=false after release, got reason=%q", reason)
	}
}

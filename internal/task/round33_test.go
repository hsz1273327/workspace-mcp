package task

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestRound33_ControlCLIRepoScopeBlocksCrossRepoTargets(t *testing.T) {
	project := "github.com/org/allowed-repo"

	blocked := []struct {
		cli  string
		args []string
	}{
		{"gh", []string{"issue", "create", "-R", "other-org/other-repo", "--title", "x"}},
		{"gh", []string{"pr", "list", "--repo", "github.com/other-org/other-repo"}},
		{"gh", []string{"--hostname", "ghe.internal", "issue", "list"}},
		{"gh", []string{"-H", "ghe.internal", "issue", "list"}},
		{"gh", []string{"api", "repos/other-org/other-repo/issues"}},
		{"tea", []string{"issues", "list", "-r", "other-org/other-repo"}},
		{"tea", []string{"issues", "list", "--login", "other.gitea.local"}},
		{"git", []string{"push", "https://github.com/other-org/other-repo.git", "HEAD"}},
		{"git", []string{"fetch", "git@github.com:other-org/other-repo.git"}},
	}
	for _, tc := range blocked {
		if err := validateControlCLIRepoScope(tc.cli, project, "", tc.args, nil); err == nil {
			t.Errorf("expected %s %v to be blocked for project %s, got nil", tc.cli, tc.args, project)
		}
	}

	allowed := []struct {
		cli  string
		args []string
	}{
		{"gh", []string{"issue", "list", "-R", "org/allowed-repo"}},
		{"gh", []string{"issue", "list", "--repo", "github.com/org/allowed-repo"}},
		{"gh", []string{"api", "repos/org/allowed-repo/issues"}},
		{"gh", []string{"api", "repos/{owner}/{repo}/issues"}},
		{"git", []string{"push", "origin", "main"}},
		{"git", []string{"fetch", "https://github.com/org/allowed-repo.git"}},
	}
	for _, tc := range allowed {
		if err := validateControlCLIRepoScope(tc.cli, project, "", tc.args, nil); err != nil {
			t.Errorf("expected %s %v to be allowed for project %s, got: %v", tc.cli, tc.args, project, err)
		}
	}
}

func TestRound33_HasActiveDockerWorkloadChecksSyncAndNilRouterSafe(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, nil)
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

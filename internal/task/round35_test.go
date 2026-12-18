package task

import (
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound35_ControlCLIScopingEdges(t *testing.T) {
	project := "github.com/org/allowed-repo"

	blocked := []struct {
		cli  string
		args []string
	}{
		// Bare positional tea repo target must fail closed.
		{"tea", []string{"repos", "delete", "other-repo"}},
		// Percent-encoded traversal / delimiter smuggling in gh api.
		{"gh", []string{"api", "repos/org/allowed-repo/%2e%2e/%2e%2e/other-org/other-repo/issues"}},
		{"gh", []string{"api", "repos/org/allowed-repo/%2E%2E/other-repo"}},
		{"gh", []string{"api", "repos/org%2fother/allowed-repo"}},
		{"gh", []string{"api", "repos/org/allowed-repo/%252e%252e/other"}},
		// Post-subcommand -H hostname override on non-api/non-pr-head commands.
		{"gh", []string{"auth", "status", "-H", "ghe.internal"}},
		{"gh", []string{"issue", "list", "-H", "ghe.internal"}},
		{"gh", []string{"repo", "view", "-H=ghe.internal"}},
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
		// gh api -H is --header, NOT --hostname.
		{"gh", []string{"api", "repos/org/allowed-repo/issues", "-H", "Accept: application/vnd.github+json"}},
		// gh pr create/list -H is --head branch, NOT --hostname.
		{"gh", []string{"pr", "create", "-H", "feature/my-branch", "--title", "t", "--body", "b"}},
		{"gh", []string{"pr", "list", "-H", "feature/my-branch"}},
		// Normal %20 in label name is still allowed.
		{"gh", []string{"api", "repos/org/allowed-repo/labels/good%20first%20issue"}},
	}
	for _, tc := range allowed {
		if err := validateControlCLIRepoScope(tc.cli, project, "", tc.args, nil); err != nil {
			t.Errorf("expected %s %v to be allowed for project %s, got: %v", tc.cli, tc.args, project, err)
		}
	}

	// Expanded git remote subcommands (send-pack / fetch-pack) inspect configured remotes.
	repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/other-org/other-repo.git\n")
	for _, sub := range []string{"send-pack", "fetch-pack", "http-push"} {
		if err := validateControlCLIRepoScope("git", project, repo, []string{sub, "origin"}, nil); err == nil {
			t.Errorf("expected git %s with cross-repo configured remote to be blocked", sub)
		}
	}
}

func TestRound35_BeginRepoWriteActivityFailsClosedOnInvalidPath(t *testing.T) {
	guard, err := security.NewPathGuard(t.TempDir(), nil)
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

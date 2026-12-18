package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestValidateGHArgs_BlocksEnvFileShortFAndRepoCreateSourceOutsideWorkspace(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, ".env.local"), []byte("K=V\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	blocked := [][]string{
		{"secret", "set", "--env-file", "/etc/passwd"},
		{"secret", "set", "-f", "/etc/passwd"},
		{"variable", "set", "--env-file=/etc/passwd"},
		{"variable", "set", "-f", "../outside.env"},
		{"repo", "create", "demo", "--source", "/etc"},
		{"repo", "create", "demo", "--source=../other-repo"},
	}
	for _, args := range blocked {
		if err := validateCLIFilePathFlagsInDir("gh", args, workDir); err == nil {
			t.Errorf("expected validateCLIFilePathFlagsInDir(gh, %v) to reject outside path", args)
		}
	}

	allowed := [][]string{
		{"secret", "set", "--env-file", ".env.local"},
		{"variable", "set", "-f", ".env.local"},
		{"repo", "create", "demo", "--source", "."},
		{"api", "repos/org/repo/issues", "-f", "title=hello"},
	}
	for _, args := range allowed {
		if err := validateCLIFilePathFlagsInDir("gh", args, workDir); err != nil {
			t.Errorf("expected validateCLIFilePathFlagsInDir(gh, %v) to pass, got: %v", args, err)
		}
	}
}

func TestForgePRGate_BlocksExternalGHAndTeaAPI(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{})
	defer mgr.Shutdown()

	pol := DefaultControlCLIPolicy()
	pol.ForgeWorkflow.PRGateEnabled = true
	mgr.controlPolicy = compileControlCLIPolicy(pol)

	for _, tc := range []struct {
		cli  string
		args []string
	}{
		{"gh", []string{"api", "repos/org/repo/pulls", "-X", "POST", "-f", "title=bypass"}},
		{"gh", []string{"api", "graphql", "-f", "query=mutation { createPullRequest }"}},
		{"tea", []string{"api", "/repos/org/repo/pulls"}},
	} {
		err := mgr.evaluateForgePRGate(context.Background(), repoRoot, repoRoot, "github.com/org/repo", tc.cli, tc.args, nil)
		if err == nil || !strings.Contains(err.Error(), "blocks raw") {
			t.Errorf("expected PR gate to block %s %v, got: %v", tc.cli, tc.args, err)
		}
	}
}

func TestValidateGitArgs_AllowsDeniedFlagNameAsCommitMessageValue(t *testing.T) {
	pol := compileControlCLIPolicy(DefaultControlCLIPolicy())

	allowed := [][]string{
		{"commit", "-m", "--output"},
		{"commit", "-am", "--git-dir"},
		{"tag", "-m", "--upload-pack"},
		{"log", "--grep", "--output"},
	}
	for _, args := range allowed {
		if err := pol.validateGitArgsInDir(args, ""); err != nil {
			t.Errorf("expected git %v to be allowed (value of option, not flag), got: %v", args, err)
		}
	}

	if err := pol.validateGitArgsInDir([]string{"commit", "--output=/tmp/evil"}, ""); err == nil {
		t.Error("expected actual --output flag on git commit to remain rejected")
	}
}

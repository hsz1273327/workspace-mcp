package subagent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
)

type rejectingRemoteGitHelper struct {
	called atomic.Int32
	err    error
}

func (r *rejectingRemoteGitHelper) PrepareGitCommand(baseEnv []string, args []string) ([]string, []string) {
	return baseEnv, args
}

func (r *rejectingRemoteGitHelper) RedactControlSecrets(raw []byte) []byte {
	return raw
}

func (r *rejectingRemoteGitHelper) ValidateGitRemotesForProject(workDir, project string) error {
	r.called.Add(1)
	return r.err
}

func TestPrepareReviewFetchValidatesRemotesBeforeFetch(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "init")
	cmd.Dir = repoDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}

	eng := &Engine{workspaceRoot: wsRoot}
	helper := &rejectingRemoteGitHelper{err: errors.New("tampered remote origin")}

	_, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "diff",
		Project:  "github.com/org/repo",
		RepoRoot: repoDir,
		BaseRef:  "main",
		HeadRef:  "feature/test",
		Fetch:    true,
		Git:      helper,
	})
	if err == nil {
		t.Fatalf("expected PrepareReview with Fetch=true to fail when remote validation fails")
	}
	if !strings.Contains(err.Error(), "validate git remotes before review fetch") {
		t.Fatalf("unexpected error: %v", err)
	}
	if helper.called.Load() == 0 {
		t.Fatalf("expected ValidateGitRemotesForProject to be called")
	}
}

func TestIsRemoteGitSubcommand(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"fetch", "origin", "main"}, true},
		{[]string{"-c", "foo=bar", "ls-remote", "origin"}, true},
		{[]string{"-C", "/tmp", "pull"}, true},
		{[]string{"status"}, false},
		{[]string{"diff", "--", "fetch"}, false},
	}
	for _, tc := range cases {
		if got := isRemoteGitSubcommand(tc.args); got != tc.want {
			t.Errorf("isRemoteGitSubcommand(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestPreparedCommandMarkReapedNilSafe(t *testing.T) {
	var nilPC *PreparedCommand
	nilPC.MarkReaped() // must not panic
	reaped := &procutil.ReapGuard{}
	pc := &PreparedCommand{reaped: reaped}
	pc.MarkReaped()
	if !reaped.IsReaped() {
		t.Fatalf("expected reaped flag to be true after MarkReaped")
	}
}

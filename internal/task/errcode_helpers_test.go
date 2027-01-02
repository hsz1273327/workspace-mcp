package task

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	wsruntime "github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestWrapErrCodePreservesSentinelsAndStaticMessage(t *testing.T) {
	if got := wrapErrCode(errcode.ExecFailed, "unused", nil); got != nil {
		t.Fatalf("wrapErrCode(nil) = %v, want nil", got)
	}

	existing := errcode.New(errcode.PolicyBlocked, "already classified")
	if got := wrapErrCode(errcode.ExecFailed, "override", existing); got != existing {
		t.Fatalf("wrapErrCode should preserve existing errcode, got %v", got)
	}

	deadlineErr := wrapErrCode(errcode.UpstreamError, "upstream failed", fmt.Errorf("rpc: %w", context.DeadlineExceeded))
	if code, ok := errcode.CodeOf(deadlineErr); !ok || code != errcode.ExecTimeout {
		t.Fatalf("CodeOf(deadlineErr) = (%q, %v), want (%q, true)", code, ok, errcode.ExecTimeout)
	}
	if !errors.Is(deadlineErr, context.DeadlineExceeded) {
		t.Fatalf("deadlineErr must preserve context.DeadlineExceeded")
	}

	canceledErr := wrapErrCode(errcode.ExecFailed, "operation canceled", context.Canceled)
	if !errors.Is(canceledErr, context.Canceled) {
		t.Fatalf("canceledErr must preserve context.Canceled")
	}

	notFoundCause := fmt.Errorf("missing binary: %w", exec.ErrNotFound)
	notFoundErr := wrapErrCode(errcode.ExecFailed, "exec failed", notFoundCause)
	if !errors.Is(notFoundErr, exec.ErrNotFound) {
		t.Fatalf("notFoundErr must preserve exec.ErrNotFound")
	}
	if _, ok := errcode.CodeOf(notFoundErr); ok {
		t.Fatalf("notFoundErr should remain unwrapped for exec.ErrNotFound sentinel")
	}

	secretCause := errors.New("ghp_SECRET_CAUSE_999")
	wrapped := wrapErrCode(errcode.UpstreamError, "static summary", secretCause)
	var ec *errcode.Error
	if !errors.As(wrapped, &ec) {
		t.Fatalf("expected *errcode.Error in chain")
	}
	if ec.Code != errcode.UpstreamError || ec.Message != "static summary" {
		t.Fatalf("errcode = (%q, %q), want (%q, %q)", ec.Code, ec.Message, errcode.UpstreamError, "static summary")
	}
	if strings.Contains(ec.Message, "ghp_SECRET_CAUSE_999") {
		t.Fatalf("raw cause leaked into errcode.Error.Message: %q", ec.Message)
	}
}

func TestForgeCLIErrorKeepsOutputOutOfErrcodeMessage(t *testing.T) {
	nilErr := forgeCLIError("gh", "pr_view", nil)
	if code, ok := errcode.CodeOf(nilErr); !ok || code != errcode.UpstreamError {
		t.Fatalf("CodeOf(nil res) = (%q, %v), want (%q, true)", code, ok, errcode.UpstreamError)
	}

	timedOutErr := forgeCLIError("gh", "pr_view", &SyncResult{TimedOut: true, Output: "ghp_SECRET_TIMEOUT"})
	if code, ok := errcode.CodeOf(timedOutErr); !ok || code != errcode.ExecTimeout {
		t.Fatalf("CodeOf(timedOut) = (%q, %v), want (%q, true)", code, ok, errcode.ExecTimeout)
	}
	if strings.Contains(timedOutErr.Error(), "ghp_SECRET_TIMEOUT") {
		t.Fatalf("timeout error leaked output: %q", timedOutErr.Error())
	}

	cliErr := forgeCLIError("gh", "issue_view", &SyncResult{ExitCode: 1, Output: "fatal: ghp_SECRET_STDERR_456"})
	var ec *errcode.Error
	if !errors.As(cliErr, &ec) {
		t.Fatalf("expected *errcode.Error in forgeCLIError")
	}
	if ec.Code != errcode.UpstreamError {
		t.Fatalf("ec.Code = %q, want %q", ec.Code, errcode.UpstreamError)
	}
	if strings.Contains(ec.Message, "ghp_SECRET_STDERR_456") {
		t.Fatalf("raw CLI output leaked into errcode.Error.Message: %q", ec.Message)
	}
}

func TestValidateGitRemoteURLNeverLeaksCredentials(t *testing.T) {
	policy := buildProjectGitScopePolicy("github.com", nil)
	cases := []string{
		"https://user:ghp_SUPER_SECRET_TOKEN@evil.example/org/other.git",
		"https://user:ghp_SUPER_SECRET_TOKEN@github.com/org/other.git",
		"://bad:ghp_SUPER_SECRET_TOKEN@url",
	}
	for _, rawURL := range cases {
		err := validateGitRemoteURLMatchesProject(rawURL, "github.com/org/demo", "github.com", "org/demo", policy)
		if err == nil {
			t.Fatalf("expected error for %q", rawURL)
		}
		if code, ok := errcode.CodeOf(err); !ok || code != errcode.PolicyBlocked {
			t.Fatalf("CodeOf(%q) = (%q, %v), want (%q, true)", rawURL, code, ok, errcode.PolicyBlocked)
		}
		if strings.Contains(err.Error(), "ghp_SUPER_SECRET_TOKEN") {
			t.Fatalf("credentialed URL leaked into error text: %q", err.Error())
		}
	}

	_, _, err := ApplyCheckpointUpdate("## Checkpoints\n- [ ] [dev] step\n", 99, "", "done")
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.InvalidParams {
		t.Fatalf("ApplyCheckpointUpdate out-of-range CodeOf = (%q, %v), want (%q, true)", code, ok, errcode.InvalidParams)
	}
}

func TestExecGitLsRemoteBoundedTypedErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stub test on unix")
	}
	binDir := t.TempDir()
	gitStub := filepath.Join(binDir, "git")
	script := `#!/bin/sh
case "$TEST_GIT_MODE" in
  timeout)
    sleep 5
    ;;
  stderr_fail)
    echo "fatal: ghp_SECRET_LS_REMOTE_ERR" >&2
    exit 128
    ;;
  success)
    echo "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa	refs/tags/v1.0.0"
    ;;
esac
exit 0
`
	if err := os.WriteFile(gitStub, []byte(script), 0o755); err != nil {
		t.Fatalf("write git stub: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	workDir := t.TempDir()

	t.Run("success", func(t *testing.T) {
		t.Setenv("TEST_GIT_MODE", "success")
		refs, err := execGitLsRemoteBounded(context.Background(), workDir, []string{"ls-remote", "origin"}, os.Environ(), nil, 2*time.Second)
		if err != nil {
			t.Fatalf("success returned unexpected error: %v", err)
		}
		if got := refs["refs/tags/v1.0.0"]; got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
			t.Fatalf("refs[refs/tags/v1.0.0] = %q, want 40*a", got)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		t.Setenv("TEST_GIT_MODE", "timeout")
		_, err := execGitLsRemoteBounded(context.Background(), workDir, []string{"ls-remote", "origin"}, os.Environ(), nil, 80*time.Millisecond)
		if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecTimeout {
			t.Fatalf("timeout CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.ExecTimeout, err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timeout error must preserve context.DeadlineExceeded: %v", err)
		}
	})

	t.Run("non_positive_timeout", func(t *testing.T) {
		_, err := execGitLsRemoteBounded(context.Background(), workDir, []string{"ls-remote", "origin"}, os.Environ(), nil, 0)
		if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecTimeout {
			t.Fatalf("timeout<=0 CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.ExecTimeout, err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timeout<=0 error must preserve context.DeadlineExceeded: %v", err)
		}
	})

	t.Run("start_failure_classified_as_exec_failed", func(t *testing.T) {
		badBinDir := t.TempDir()
		badGit := filepath.Join(badBinDir, "git")
		if err := os.WriteFile(badGit, []byte("#!/nonexistent/interpreter/for/test\n"), 0o755); err != nil {
			t.Fatalf("write bad-shebang git stub: %v", err)
		}
		t.Setenv("PATH", badBinDir)
		_, err := execGitLsRemoteBounded(context.Background(), workDir, []string{"ls-remote", "origin"}, os.Environ(), nil, 2*time.Second)
		if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecFailed {
			t.Fatalf("local cmd.Start failure CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.ExecFailed, err)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		t.Setenv("TEST_GIT_MODE", "timeout")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := execGitLsRemoteBounded(ctx, workDir, []string{"ls-remote", "origin"}, os.Environ(), nil, 2*time.Second)
		if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecFailed {
			t.Fatalf("canceled CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.ExecFailed, err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled error must preserve context.Canceled: %v", err)
		}
	})

	t.Run("stderr_failure", func(t *testing.T) {
		t.Setenv("TEST_GIT_MODE", "stderr_fail")
		_, err := execGitLsRemoteBounded(context.Background(), workDir, []string{"ls-remote", "origin"}, os.Environ(), nil, 2*time.Second)
		var ec *errcode.Error
		if !errors.As(err, &ec) || ec.Code != errcode.UpstreamError {
			t.Fatalf("stderr failure errcode = %v, want %q; err=%v", ec, errcode.UpstreamError, err)
		}
		if strings.Contains(ec.Message, "ghp_SECRET_LS_REMOTE_ERR") {
			t.Fatalf("stderr leaked into errcode.Error.Message: %q", ec.Message)
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("stderr failure must preserve *exec.ExitError cause: %v", err)
		}
	})
}

func TestGitReleasePolicyTypedErrorMappings(t *testing.T) {
	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("remote", "add", "origin", "https://github.com/org/repo.git")

	err := verifyRemoteReleaseAlignment(context.Background(), repoDir, repoDir, os.Environ(), "", "v1.0.0", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil)
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.PolicyBlocked {
		t.Fatalf("nil lsRemoteFn CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.PolicyBlocked, err)
	}

	err = verifyRemoteReleaseAlignment(context.Background(), repoDir, repoDir, os.Environ(), "", "v1.0.0", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", func(context.Context, ...string) (map[string]string, error) {
		return map[string]string{"refs/tags/v1.0.0": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, nil
	})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.PolicyBlocked {
		t.Fatalf("tag mismatch CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.PolicyBlocked, err)
	}

	_, _, err = resolveReleaseCommitOID(context.Background(), repoDir, repoDir, os.Environ(), "nonexistent-ref-xyz", "v1.0.0")
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.InvalidParams {
		t.Fatalf("unresolved target ref CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.InvalidParams, err)
	}

	err = validateReleaseRefSyntax("HEAD~1", "target ref")
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.InvalidParams {
		t.Fatalf("invalid ref syntax CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.InvalidParams, err)
	}

	_, _, err = listGitTreeFiles(context.Background(), t.TempDir(), "", os.Environ(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecFailed {
		t.Fatalf("unopenable repo listGitTreeFiles CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.ExecFailed, err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = listGitTreeFiles(canceledCtx, repoDir, "", os.Environ(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecFailed || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled listGitTreeFiles = (%q, %v, %v), want ExecFailed + Canceled", code, ok, err)
	}

	expiredCtx, expiredCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expiredCancel()
	err = checkReleaseBilingualDocs(expiredCtx, repoDir, repoDir, os.Environ(), "HEAD", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil, nil, effectiveGitCommitPolicy{checkBilingualLinks: true})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecTimeout || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired checkReleaseBilingualDocs = (%q, %v, %v), want ExecTimeout + DeadlineExceeded", code, ok, err)
	}

	err = checkReleaseBilingualDocs(context.Background(), t.TempDir(), "", os.Environ(), "HEAD", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", []string{"README.md"}, map[string]string{"README.md": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, effectiveGitCommitPolicy{checkBilingualLinks: true})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecFailed {
		t.Fatalf("unopenable repo checkReleaseBilingualDocs CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.ExecFailed, err)
	}

	// Unsupported symbolic namespace (e.g. refs/custom/foo) must return PolicyBlocked.
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# test\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")
	headCmd := exec.Command("git", "rev-parse", "HEAD")
	headCmd.Dir = repoDir
	headOut, headErr := headCmd.Output()
	if headErr != nil {
		t.Fatalf("git rev-parse HEAD: %v", headErr)
	}
	runGit("update-ref", "refs/custom/release", strings.TrimSpace(string(headOut)))
	if _, _, _, err := resolveRemoteTargetSpec(context.Background(), repoDir, repoDir, os.Environ(), "refs/custom/release", "v1.0.0"); err == nil {
		t.Fatalf("expected PolicyBlocked for unsupported target namespace")
	} else if code, ok := errcode.CodeOf(err); !ok || code != errcode.PolicyBlocked {
		t.Fatalf("unsupported namespace CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.PolicyBlocked, err)
	}
}

func TestWorkflowIssueCloseDuplicateCommentTimeoutReturnsExecTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell stub test on unix")
	}
	proj := "github.com/org/repo"
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, wsruntime.NewRouter(wsruntime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		DefaultSyncTimeout: 600 * time.Millisecond,
		MaxSyncTimeout:     2 * time.Second,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	t.Cleanup(mgr.Shutdown)

	binDir := t.TempDir()
	ghStub := filepath.Join(binDir, "gh")
	script := "#!/bin/sh\nif [ \"$1\" = \"issue\" ] && [ \"$2\" = \"comment\" ]; then\n  sleep 5\nfi\necho \"closed\"\nexit 0\n"
	if err := os.WriteFile(ghStub, []byte(script), 0o755); err != nil {
		t.Fatalf("write gh stub: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err = mgr.workflowIssueClose(context.Background(), proj, repoDir, ForgePlatformGitHub, ForgeWorkflowRequest{
		IssueNumber: 42,
		Reason:      "duplicate",
		DuplicateOf: 10,
		Body:        "Duplicate of #10",
	})
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.ExecTimeout {
		t.Fatalf("duplicate comment timeout CodeOf = (%q, %v), want (%q, true); err=%v", code, ok, errcode.ExecTimeout, err)
	}
	if !strings.Contains(err.Error(), "closed as duplicate, but posting comment timed out") {
		t.Fatalf("unexpected duplicate comment timeout message: %v", err)
	}
}

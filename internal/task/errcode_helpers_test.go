package task

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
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

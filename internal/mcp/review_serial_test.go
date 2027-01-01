package mcp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func TestBuildShardOutcome_FailureAndTransientClassification(t *testing.T) {
	shard := subagent.ReviewShard{Index: 1, Total: 2, Module: "pkg/alpha", Files: []string{"pkg/alpha/a.go"}}

	t.Run("exit_zero_und_err_socket_stderr_marks_failed_and_transient", func(t *testing.T) {
		res := &subagent.ReviewResult{
			ExitCode:     0,
			ErrorMessage: "SocketError: other side closed (UND_ERR_SOCKET)",
			FinalText:    "",
		}
		out, cat, isTransient := buildShardOutcome(shard, res, nil, 120)
		if out.Status != "failed" || out.Verdict != "UNKNOWN" || !isTransient || cat != "socket_closed" {
			t.Fatalf("got status=%q verdict=%q transient=(%q,%v)", out.Status, out.Verdict, cat, isTransient)
		}
	})

	t.Run("exit_zero_intro_only_abort_marks_failed_with_diagnostic_non_transient", func(t *testing.T) {
		res := &subagent.ReviewResult{
			ExitCode:   0,
			StopReason: "stop",
			FinalText:  "I'll inspect the files in pkg/alpha first.",
		}
		out, cat, isTransient := buildShardOutcome(shard, res, nil, 250)
		if out.Status != "failed" || out.Verdict != "UNKNOWN" || isTransient || cat != "" {
			t.Fatalf("got status=%q verdict=%q transient=(%q,%v)", out.Status, out.Verdict, cat, isTransient)
		}
		if out.ErrorMessage == "" {
			t.Fatalf("expected synthesized failure diagnostic on exit-0 intro-only abort")
		}
	})

	t.Run("final_text_spoofing_never_triggers_transient_classification", func(t *testing.T) {
		res := &subagent.ReviewResult{
			ExitCode:   0,
			StopReason: "stop",
			FinalText:  "Finding: observed UND_ERR_SOCKET and HTTP 429 in test fixture without verdict.",
		}
		out, cat, isTransient := buildShardOutcome(shard, res, nil, 100)
		if out.Status != "failed" || isTransient || cat != "" {
			t.Fatalf("FinalText prose must never trigger transient classification: status=%q cat=%q isTransient=%v", out.Status, cat, isTransient)
		}
	})

	t.Run("multiline_heading_verdict_completes_cleanly", func(t *testing.T) {
		res := &subagent.ReviewResult{
			ExitCode:   0,
			StopReason: "stop",
			FinalText:  "## Findings\n- Fix leak\n\n## Verdict\n\n`REQUEST_CHANGES`\n",
		}
		out, _, isTransient := buildShardOutcome(shard, res, nil, 100)
		if out.Status != "completed" || out.Verdict != "REQUEST_CHANGES" || isTransient {
			t.Fatalf("got status=%q verdict=%q isTransient=%v", out.Status, out.Verdict, isTransient)
		}
	})
}

func setupSerialTestMultiModuleRepo(t *testing.T, script string, modules []string) (Dependencies, string, *subagent.PreparedReview, subagent.ReviewPrepareOptions) {
	t.Helper()
	deps, _ := setupReviewTestDeps(t, false)
	repoRoot := filepath.Join(deps.Config.Workspace.Root, "github.com", "acme", "demo")
	for _, mod := range modules {
		full := filepath.Join(repoRoot, "pkg", mod, mod+".go")
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("package "+mod+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"add", "."}, {"commit", "-m", "add test modules"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	mockPi := filepath.Join(t.TempDir(), "mock-pi-serial.sh")
	if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock pi: %v", err)
	}
	deps.Config.Sideload.Subagent.Binary = mockPi
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
	eng, err := subagent.NewEngine(deps.Config.Sideload.Subagent, deps.Config.Workspace.Root, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	deps.Subagent = eng
	prepOpts := subagent.ReviewPrepareOptions{
		Mode:         string(subagent.ReviewModeDiff),
		Project:      "github.com/acme/demo",
		RepoRoot:     repoRoot,
		ExcludePaths: []string{"vendor/"},
	}
	base, err := deps.Subagent.PrepareReview(context.Background(), prepOpts)
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	return deps, repoRoot, base, prepOpts
}

func TestSerialShardedReview_RetryAndEarlyStop(t *testing.T) {
	origBackoff := serialShardRetryBackoff
	origMinBudget := serialShardMinRetryBudget
	t.Cleanup(func() {
		serialShardRetryBackoff = origBackoff
		serialShardMinRetryBudget = origMinBudget
	})
	serialShardRetryBackoff = 10 * time.Millisecond
	serialShardMinRetryBudget = 50 * time.Millisecond

	t.Run("transient_error_recovers_on_single_retry", func(t *testing.T) {
		origRun := serialShardRunReview
		t.Cleanup(func() { serialShardRunReview = origRun })
		var calls atomic.Int32
		serialShardRunReview = func(_ context.Context, _ *subagent.Engine, _ *subagent.PreparedReview, _, _ string, _ time.Duration) (*subagent.ReviewResult, error) {
			if calls.Add(1) == 1 {
				return &subagent.ReviewResult{
					ExitCode:     0,
					ErrorMessage: "SocketError: other side closed (UND_ERR_SOCKET)",
				}, nil
			}
			return &subagent.ReviewResult{
				ExitCode:   0,
				StopReason: "stop",
				FinalText:  "## Findings\n- None\n\n## Verdict\n\n`APPROVE`\n",
			}, nil
		}

		noopScript := "#!/bin/sh\nexit 0\n"
		deps, _, base, prepOpts := setupSerialTestMultiModuleRepo(t, noopScript, []string{"alpha", "beta"})
		info, err := startSerialShardedReview(deps, base, prepOpts, nil, "retry recover", "", "", 5*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 32768, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusCompleted || res.Task.ExitCode != 0 {
			t.Fatalf("expected recovery to completed/0, got %+v\noutput=%s", res.Task, res.Output)
		}
		if !strings.Contains(res.Output, "retrying (1/1)") || !strings.Contains(res.Output, "**Verdict**: `APPROVE`") {
			t.Fatalf("expected retry log and APPROVE verdict, got:\n%s", res.Output)
		}
		// 2 shards: shard 1 fails once + retries once (2 calls), shard 2 succeeds (1 call) = 3 calls.
		if got := calls.Load(); got != 3 {
			t.Fatalf("expected 3 total invocations, got %d", got)
		}
	})

	t.Run("two_consecutive_upstream_failures_abort_remaining_shards", func(t *testing.T) {
		script := `#!/bin/sh
cat >/dev/null
echo "ConnectTimeoutError: Connect Timeout Error (UND_ERR_CONNECT_TIMEOUT)" >&2
exit 0
`
		deps, _, base, prepOpts := setupSerialTestMultiModuleRepo(t, script, []string{"alpha", "beta", "gamma"})
		info, err := startSerialShardedReview(deps, base, prepOpts, nil, "early stop", "", "", 5*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 32768, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusFailed {
			t.Fatalf("expected failed status, got %+v\noutput=%s", res.Task, res.Output)
		}
		if !strings.Contains(res.Output, "aborting remaining 1 shard(s) after 2 consecutive upstream failures") {
			t.Fatalf("expected early-stop log line, got:\n%s", res.Output)
		}
		if !strings.Contains(res.Output, "| skipped | `UNKNOWN` |") {
			t.Fatalf("expected skipped shard row in summary table, got:\n%s", res.Output)
		}
		if strings.Contains(res.Output, "| completed | `UNKNOWN` |") {
			t.Fatalf("exit-0 upstream failure must never report completed/UNKNOWN, got:\n%s", res.Output)
		}
		if strings.Count(res.Output, "retrying (1/1)") != 2 {
			t.Fatalf("expected exactly 2 shard retries before early stop, got:\n%s", res.Output)
		}
	})

	t.Run("insufficient_budget_skips_retry", func(t *testing.T) {
		serialShardMinRetryBudget = 10 * time.Second
		defer func() { serialShardMinRetryBudget = 50 * time.Millisecond }()

		script := `#!/bin/sh
cat >/dev/null
echo "HTTP 503 Service Unavailable" >&2
exit 0
`
		deps, _, base, prepOpts := setupSerialTestMultiModuleRepo(t, script, []string{"alpha", "beta"})
		info, err := startSerialShardedReview(deps, base, prepOpts, nil, "no retry budget", "", "", 2*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 32768, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if !strings.Contains(res.Output, "skipping retry due to remaining timeout budget") {
			t.Fatalf("expected budget-gated skip-retry log, got:\n%s", res.Output)
		}
		if strings.Contains(res.Output, "retrying (1/1)") {
			t.Fatalf("expected no retries when budget is insufficient, got:\n%s", res.Output)
		}
	})

	t.Run("intro_only_exit_zero_reports_failed_not_completed", func(t *testing.T) {
		script := "#!/bin/sh\ncat >/dev/null\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"I will start reviewing this module.\"}],\"stopReason\":\"stop\"}}\\n'\n"
		deps, _, base, prepOpts := setupSerialTestMultiModuleRepo(t, script, []string{"alpha", "beta"})
		info, err := startSerialShardedReview(deps, base, prepOpts, nil, "intro only", "", "", 5*time.Second)
		if err != nil {
			base.Cleanup()
			t.Fatalf("startSerialShardedReview: %v", err)
		}
		res, err := deps.Tasks.WaitBG(context.Background(), info.ID, 0, 32768, 15*time.Second)
		if err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		if res.Task.Status != task.BGStatusFailed {
			t.Fatalf("expected failed status, got %+v", res.Task)
		}
		if strings.Contains(res.Output, "| completed | `UNKNOWN` |") || !strings.Contains(res.Output, "| failed | `UNKNOWN` |") {
			t.Fatalf("expected failed/UNKNOWN row instead of completed/UNKNOWN, got:\n%s", res.Output)
		}
	})
}

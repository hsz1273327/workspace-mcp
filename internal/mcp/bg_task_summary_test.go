package mcp

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func TestBGTaskSummaryRealSubagentStartupCrashHonorsTailBytes(t *testing.T) {
	rawCrash := "prefix-noise-line-0123456789\nfatal: CRASH_TAIL_MARKER\n"
	mgr := task.NewManager(nil, nil, nil, task.Limits{
		DefaultBGTimeout:     30 * time.Second,
		MaxBGTimeout:         60 * time.Second,
		DefaultBGWaitTimeout: 5 * time.Second,
		MaxBGWaitTimeout:     10 * time.Second,
	})
	t.Cleanup(func() { mgr.Shutdown() })

	info, err := mgr.StartExternalBG(task.ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         task.BGTaskKindReview,
		Project:      "github.com/test/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code crash test",
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(ctx, "sh", "-c", "printf '%s\n' 'prefix-noise-line-0123456789' 'fatal: CRASH_TAIL_MARKER' >&2; exit 2")
			return cmd, nil, nil
		},
		FormatSummary: func(raw []byte) string {
			return subagent.FormatParsedSummary(subagent.ParsePiJSONL(raw))
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG failed: %v", err)
	}

	// Wait for crash completion, requesting summary mode with a tight tail_bytes bound.
	res, err := mgr.WaitBGWithOptions(context.Background(), info.ID, 0, 0, task.WaitBGOptions{
		WaitTimeout: 5 * time.Second,
		OutputMode:  task.BGOutputModeSummary,
		TailBytes:   32,
	})
	if err != nil {
		t.Fatalf("WaitBGWithOptions failed: %v", err)
	}
	if res.Task.Status != task.BGStatusFailed {
		t.Fatalf("expected failed status, got %s", res.Task.Status)
	}
	if res.TotalBytes != int64(len(rawCrash)) {
		t.Fatalf("expected clean total_bytes=%d without duplicate wrapper, got %d", len(rawCrash), res.TotalBytes)
	}
	if len(res.Output) > 32 {
		t.Fatalf("expected startup crash fallback to honor tail_bytes=32, got len=%d out=%q", len(res.Output), res.Output)
	}
	if !strings.Contains(res.Output, "CRASH_TAIL_MARKER") {
		t.Fatalf("expected tail output to include CRASH_TAIL_MARKER, got %q", res.Output)
	}
	if !res.Truncated {
		t.Fatalf("expected truncated=true when tail_bytes=32 < total_bytes=%d", res.TotalBytes)
	}

	// Requesting tail_bytes larger than raw crash output returns clean stderr without synthetic wrapper duplication.
	fullRes, err := mgr.PollBGWithOptions(info.ID, 0, 0, task.WaitBGOptions{
		OutputMode: task.BGOutputModeSummary,
		TailBytes:  512,
	})
	if err != nil {
		t.Fatalf("full tail poll failed: %v", err)
	}
	if fullRes.Output != rawCrash || strings.Contains(fullRes.Output, "=== SUBAGENT SUMMARY ===") {
		t.Fatalf("expected clean raw crash output without synthetic wrapper, got %q", fullRes.Output)
	}
}

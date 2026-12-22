package task

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestStartInProcessBG_RunsRedactsAndCompletes(t *testing.T) {
	ws := t.TempDir()
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 0, nil)
	mgr := NewManager(nil, nil, out, Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})

	var completed atomic.Int32
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      ws,
		CommandLabel: "review_code[diff]: test [serial 2 shards]",
		ReadOnly:     true,
		Redact: func(b []byte) []byte {
			return []byte(strings.ReplaceAll(string(b), "SUPERSECRET", "[REDACTED]"))
		},
		FormatSummary: func(raw []byte) string { return strings.TrimSpace(string(raw)) },
		Run: func(_ context.Context, w io.Writer) (int, error) {
			_, err := io.WriteString(w, "**Verdict**: `APPROVE`\nleak=SUPERSECRET\n")
			return 0, err
		},
		OnComplete: func(_ BGStatus) {
			completed.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}

	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 8192, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.Status != BGStatusCompleted || res.Task.ExitCode != 0 {
		t.Fatalf("unexpected task status: %+v", res.Task)
	}
	if completed.Load() != 1 {
		t.Fatalf("expected OnComplete called once, got %d", completed.Load())
	}
	if strings.Contains(res.Output, "SUPERSECRET") || !strings.Contains(res.Output, "[REDACTED]") {
		t.Fatalf("expected redacted output, got %q", res.Output)
	}
}

func TestStartInProcessBG_KillCancelsContext(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	started := make(chan struct{})
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[full]: cancel test",
		ReadOnly:     true,
		Run: func(ctx context.Context, _ io.Writer) (int, error) {
			close(started)
			<-ctx.Done()
			return -1, ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	<-started
	if _, err := mgr.KillBG(info.ID); err != nil {
		t.Fatalf("KillBG: %v", err)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.Status != BGStatusKilled {
		t.Fatalf("expected killed status, got %q", res.Task.Status)
	}
}

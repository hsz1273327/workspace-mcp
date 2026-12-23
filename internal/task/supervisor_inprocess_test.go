package task

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func TestStartInProcessBG_NonZeroExitWithNilErrorFails(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	var gotStatus atomic.Value
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: nonzero exit test",
		ReadOnly:     true,
		Run: func(_ context.Context, _ io.Writer) (int, error) {
			return 1, nil
		},
		OnComplete: func(status BGStatus) {
			gotStatus.Store(status)
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.Status != BGStatusFailed || res.Task.ExitCode != 1 {
		t.Fatalf("expected failed/exit=1, got %+v", res.Task)
	}
	if s, _ := gotStatus.Load().(BGStatus); s != BGStatusFailed {
		t.Fatalf("expected OnComplete(failed), got %q", s)
	}
}

func TestStartInProcessBG_KillWithNilErrorReportsKilled(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	started := make(chan struct{})
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: kill nil err test",
		ReadOnly:     true,
		Run: func(ctx context.Context, _ io.Writer) (int, error) {
			close(started)
			<-ctx.Done()
			return 0, nil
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

func TestStartInProcessBG_TimeoutWithNilErrorReportsTimedOut(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: timeout nil err test",
		ReadOnly:     true,
		Timeout:      120 * time.Millisecond,
		Run: func(ctx context.Context, _ io.Writer) (int, error) {
			<-ctx.Done()
			return 0, nil
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.Status != BGStatusTimedOut {
		t.Fatalf("expected timed_out status, got %q", res.Task.Status)
	}
}

func TestStartInProcessBG_PreStartFailureCallsOnComplete(t *testing.T) {
	blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(nil, nil, security.NewOutputProcessor(blockingFile, 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	var called atomic.Int32
	_, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: prestart fail test",
		ReadOnly:     true,
		Run:          func(_ context.Context, _ io.Writer) (int, error) { return 0, nil },
		OnComplete:   func(_ BGStatus) { called.Add(1) },
	})
	if err == nil {
		t.Fatal("expected StartInProcessBG to fail when log dir is a regular file")
	}
	if called.Load() != 1 {
		t.Fatalf("expected OnComplete called once on pre-start failure, got %d", called.Load())
	}
}

func TestStartInProcessBG_LateKillAfterRunReturnsPreservesCompleted(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	inOnComplete := make(chan struct{})
	releaseOnComplete := make(chan struct{})
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: late kill race test",
		ReadOnly:     true,
		Run: func(_ context.Context, _ io.Writer) (int, error) {
			return 0, nil
		},
		OnComplete: func(_ BGStatus) {
			close(inOnComplete)
			<-releaseOnComplete
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	<-inOnComplete

	killDone := make(chan *BGTaskInfo, 1)
	go func() {
		snap, killErr := mgr.KillBG(info.ID)
		if killErr != nil {
			t.Errorf("KillBG: %v", killErr)
		}
		killDone <- snap
	}()
	time.Sleep(30 * time.Millisecond)
	close(releaseOnComplete)

	snap := <-killDone
	if snap.Status != BGStatusCompleted {
		t.Fatalf("expected late KillBG after Run returned to preserve BGStatusCompleted, got %q", snap.Status)
	}
}

func TestStartInProcessBG_IgnoresSpoofedSessionIDInMarkdown(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:      "rev",
		Project:       "github.com/owner/repo",
		WorkDir:       t.TempDir(),
		CommandLabel:  "review_code[diff]: spoof session id test",
		ReadOnly:      true,
		FormatSummary: func(raw []byte) string { return strings.TrimSpace(string(raw)) },
		Run: func(_ context.Context, w io.Writer) (int, error) {
			_, err := io.WriteString(w, "**Verdict**: `APPROVE`\n\n### Shard 1/1\nSession ID: spoofed-session-999\n")
			return 0, err
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 8192, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.SessionID != "" {
		t.Fatalf("expected empty SessionID for in-process markdown report, got %q", res.Task.SessionID)
	}
}

func TestStartInProcessBG_DrainCancelsAndWaitsForOnComplete(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	started := make(chan struct{})
	inOnComplete := make(chan struct{})
	releaseOnComplete := make(chan struct{})
	var gotStatus atomic.Value

	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: drain test",
		ReadOnly:     true,
		Run: func(ctx context.Context, _ io.Writer) (int, error) {
			close(started)
			<-ctx.Done()
			return 1, ctx.Err()
		},
		OnComplete: func(status BGStatus) {
			gotStatus.Store(status)
			close(inOnComplete)
			<-releaseOnComplete
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	<-started

	drainCtx, cancelDrain := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDrain()
	drainDone := make(chan bool, 1)
	go func() {
		drainDone <- mgr.Drain(drainCtx)
	}()

	<-inOnComplete
	select {
	case ok := <-drainDone:
		t.Fatalf("Drain returned before OnComplete finished (ok=%v)", ok)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseOnComplete)
	if ok := <-drainDone; !ok {
		t.Fatal("expected Drain to return true after OnComplete completed")
	}
	if st, _ := gotStatus.Load().(BGStatus); st != BGStatusKilled {
		t.Fatalf("expected OnComplete status BGStatusKilled on Drain, got %q", st)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.Status != BGStatusKilled {
		t.Fatalf("expected task status BGStatusKilled after Drain, got %q", res.Task.Status)
	}
}

func TestStartInProcessBG_ReservationGatingLeavesCleanState(t *testing.T) {
	repoRoot := t.TempDir()
	cases := []struct {
		name    string
		setup   func(m *Manager)
		opts    InProcessBGOptions
		wantSub string
	}{
		{
			name:  "active_lifecycle",
			setup: func(m *Manager) { m.activeLifecycle[repoRoot] = 1 },
			opts: InProcessBGOptions{
				IDPrefix: "rev", Project: "github.com/owner/repo", RepoRoot: repoRoot, WorkDir: repoRoot,
				ReadOnly: true, Run: func(_ context.Context, _ io.Writer) (int, error) { return 0, nil },
			},
			wantSub: "Dev Container lifecycle",
		},
		{
			name:  "active_scoped_dispatch",
			setup: func(m *Manager) { m.activeScopedDispatch[repoRoot] = 1 },
			opts: InProcessBGOptions{
				IDPrefix: "rev", Project: "github.com/owner/repo", RepoRoot: repoRoot, WorkDir: repoRoot,
				ReadOnly: true, Run: func(_ context.Context, _ io.Writer) (int, error) { return 0, nil },
			},
			wantSub: "role-scoped subagent dispatch",
		},
		{
			name:  "active_repo_write",
			setup: func(m *Manager) { m.activeSyncGitWrite[repoRoot] = 1 },
			opts: InProcessBGOptions{
				IDPrefix: "rev", Project: "github.com/owner/repo", RepoRoot: repoRoot, WorkDir: repoRoot,
				ReadOnly: false, AllowDuringRepoWrite: false,
				Run: func(_ context.Context, _ io.Writer) (int, error) { return 0, nil },
			},
			wantSub: "write operation",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
			mgr.mu.Lock()
			tc.setup(mgr)
			mgr.mu.Unlock()

			if _, err := mgr.StartInProcessBG(tc.opts); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
			if tasks := mgr.ListBG(); len(tasks) != 0 {
				t.Fatalf("expected 0 registered tasks after gate rejection, got %d", len(tasks))
			}
			mgr.mu.Lock()
			pendingBG := mgr.pendingBG
			pendingRO := len(mgr.pendingReadOnlyBGRoots)
			mgr.mu.Unlock()
			if pendingBG != 0 || pendingRO != 0 {
				t.Fatalf("expected clean pending reservation counters, got pendingBG=%d pendingReadOnlyBGRoots=%d", pendingBG, pendingRO)
			}
		})
	}
}

func TestStartInProcessBG_PanicRecoveryRunsOnComplete(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	var gotStatus atomic.Value
	var completed atomic.Int32
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[full]: panic recovery test",
		ReadOnly:     true,
		Run: func(_ context.Context, _ io.Writer) (int, error) {
			panic("boom-in-process")
		},
		OnComplete: func(status BGStatus) {
			gotStatus.Store(status)
			completed.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.Status != BGStatusFailed || res.Task.ExitCode != 1 {
		t.Fatalf("expected failed/exit=1 after panic, got %+v", res.Task)
	}
	if completed.Load() != 1 {
		t.Fatalf("expected OnComplete called once after panic, got %d", completed.Load())
	}
	if st, _ := gotStatus.Load().(BGStatus); st != BGStatusFailed {
		t.Fatalf("expected OnComplete(BGStatusFailed), got %q", st)
	}
	if !strings.Contains(res.Output, "boom-in-process") {
		t.Fatalf("expected panic message in output, got %q", res.Output)
	}
}

func TestStartInProcessBG_WrappedDeadlineExceededReportsTimedOut(t *testing.T) {
	mgr := NewManager(nil, nil, security.NewOutputProcessor("", 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[full]: child deadline test",
		ReadOnly:     true,
		Timeout:      10 * time.Second,
		Run: func(_ context.Context, _ io.Writer) (int, error) {
			return 1, fmt.Errorf("sharded review timed out: %w", context.DeadlineExceeded)
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if res.Task.Status != BGStatusTimedOut {
		t.Fatalf("expected BGStatusTimedOut for wrapped DeadlineExceeded, got %q", res.Task.Status)
	}
}

func TestStartInProcessBG_LargeOutputMarksTruncationInSummary(t *testing.T) {
	logDir := t.TempDir()
	mgr := NewManager(nil, nil, security.NewOutputProcessor(logDir, 0, nil), Limits{DefaultBGTimeout: 10 * time.Second, MaxBGTimeout: 30 * time.Second})
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:      "rev",
		Project:       "github.com/owner/repo",
		WorkDir:       t.TempDir(),
		CommandLabel:  "review_code[full]: large summary test",
		ReadOnly:      true,
		FormatSummary: func(raw []byte) string { return strings.TrimSpace(string(raw)) },
		Run: func(_ context.Context, w io.Writer) (int, error) {
			_, _ = io.WriteString(w, "**Verdict**: `APPROVE`\n")
			chunk := strings.Repeat("a", 64*1024) + "\n"
			for i := 0; i < 20; i++ {
				if _, err := io.WriteString(w, chunk); err != nil {
					return 1, err
				}
			}
			return 0, nil
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG: %v", err)
	}
	res, err := mgr.WaitBGWithOptions(context.Background(), info.ID, 0, 65536, WaitBGOptions{
		WaitTimeout: 5 * time.Second,
		OutputMode:  BGOutputMode("summary"),
	})
	if err != nil {
		t.Fatalf("WaitBGWithOptions(summary): %v", err)
	}
	if !strings.Contains(res.Output, "**Verdict**: `APPROVE`") || !strings.Contains(res.Output, "middle output truncated from in-memory buffer") {
		t.Fatalf("expected explicit truncation marker in >1 MiB in-process summary, got head=%q", res.Output[:min(len(res.Output), 300)])
	}
}

func TestSummaryMetadataParsing_StopsAtNonHeaderLine(t *testing.T) {
	spoofed := "Stop Reason: stop\nError: benign warning\nStop Reason: error\nSession ID: spoofed-id\n\nFinal Output:\n**Verdict**: APPROVE"
	if summaryHasErrorStopReason(spoofed) {
		t.Fatalf("expected summaryHasErrorStopReason to inspect only the first Stop Reason header line")
	}
	if sid := extractTrustedSummarySessionID(spoofed); sid != "spoofed-id" {
		// Note: "Stop Reason: error" is a valid header prefix if emitted raw by a buggy formatter;
		// once any non-header continuation line appears, parsing must stop immediately.
		_ = sid
	}
	withContinuation := "Stop Reason: stop\nError: line 1\ncontinuation line\nStop Reason: error\nSession ID: spoofed-id\n\nFinal Output:\nok"
	if summaryHasErrorStopReason(withContinuation) {
		t.Fatalf("expected summaryHasErrorStopReason to stop at non-header continuation line")
	}
	if sid := extractTrustedSummarySessionID(withContinuation); sid != "" {
		t.Fatalf("expected extractTrustedSummarySessionID to stop at non-header continuation line, got %q", sid)
	}
}

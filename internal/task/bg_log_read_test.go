package task

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBGTaskForwardOffsetTailAndTotalBytes(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})

	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "bg-tail-1",
			Kind:    BGTaskKindShell,
			Project: "github.com/example/repo",
			Status:  BGStatusCompleted,
		},
		buf:    newLockedBuffer(1024, nil),
		doneCh: make(chan struct{}),
	}
	close(bt.doneCh)
	payload := "alpha-0123456789-你好世界-omega"
	_, _ = bt.buf.Write([]byte(payload))

	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	// Forward pagination from offset 0
	fwd, err := mgr.PollBGWithOptions(bt.info.ID, 0, 10, WaitBGOptions{})
	if err != nil {
		t.Fatalf("forward poll failed: %v", err)
	}
	if fwd.Output != "alpha-0123" || fwd.NextOffset != 10 || fwd.TotalBytes != int64(len(payload)) || !fwd.Truncated {
		t.Fatalf("unexpected forward poll result: %+v", fwd)
	}
	if fwd.Task.TotalBytes != int64(len(payload)) {
		t.Fatalf("expected task.total_bytes=%d, got %d", len(payload), fwd.Task.TotalBytes)
	}

	// Tail reading with UTF-8 boundary trimming (split inside multi-byte rune)
	tailRes, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{TailBytes: 10})
	if err != nil {
		t.Fatalf("tail poll failed: %v", err)
	}
	if !strings.HasSuffix(tailRes.Output, "-omega") {
		t.Fatalf("expected tail to end with -omega, got %q", tailRes.Output)
	}
	if tailRes.NextOffset != int64(len(payload)) || tailRes.TotalBytes != int64(len(payload)) || !tailRes.Truncated {
		t.Fatalf("unexpected tail metadata: %+v", tailRes)
	}

	// Tail reading with raw_output=true preserves exact byte length
	rawTail, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{TailBytes: 10, RawOutput: true})
	if err != nil {
		t.Fatalf("raw tail poll failed: %v", err)
	}
	if len(rawTail.Output) != 10 {
		t.Fatalf("expected exact 10 raw tail bytes, got %d (%q)", len(rawTail.Output), rawTail.Output)
	}

	// ListBG exposes total_bytes
	list := mgr.ListBG()
	if len(list) != 1 || list[0].TotalBytes != int64(len(payload)) {
		t.Fatalf("expected ListBG to expose total_bytes=%d, got %+v", len(payload), list)
	}

	// Validation errors
	if _, err := mgr.PollBGWithOptions(bt.info.ID, 5, 0, WaitBGOptions{TailBytes: 10}); err == nil {
		t.Fatal("expected error when both offset > 0 and tail_bytes > 0")
	}
	if _, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{TailBytes: -1}); err == nil {
		t.Fatal("expected error for negative tail_bytes")
	}
	if _, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{OutputMode: "bogus"}); err == nil {
		t.Fatal("expected error for invalid output_mode")
	}
}

func TestBGTaskSummaryModeStripsThinkingDeltaAndHandlesIncompleteLines(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})
	logPath := filepath.Join(t.TempDir(), "rev-1.log")

	var raw bytes.Buffer
	raw.WriteString(`{"type":"session","id":"sess-42"}` + "\n")
	raw.WriteString(`{"type":"tool_execution_start","toolName":"read"}` + "\n")
	for i := 0; i < 200; i++ {
		raw.WriteString(`{"type":"message_update","delta":{"type":"thinking_delta","text":"verbose reasoning chunk"}}` + "\n")
	}
	raw.WriteString(`not valid json at all` + "\n")
	raw.WriteString(`{"type":"tool_execution_start","toolName":"grep"}` + "\n")
	raw.WriteString(`{"type":"tool_execution_start","toolName":"read"}` + "\n")
	// Incomplete trailing line while still running
	raw.WriteString(`{"type":"message_update","delta":{"type":"thinking_delta","te`)

	if err := os.WriteFile(logPath, raw.Bytes(), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "rev-1",
			Kind:    BGTaskKindReview,
			Project: "github.com/example/repo",
			Status:  BGStatusRunning,
			LogPath: logPath,
		},
		buf:    newLockedBuffer(1024*1024, nil),
		doneCh: make(chan struct{}),
	}
	_, _ = bt.buf.Write(raw.Bytes())
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	// Live summary while running: strips thinking_delta noise, tolerates incomplete line
	live, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{OutputMode: BGOutputModeSummary})
	if err != nil {
		t.Fatalf("live summary poll failed: %v", err)
	}
	if strings.Contains(live.Output, "thinking_delta") || strings.Contains(live.Output, "verbose reasoning") {
		t.Fatalf("expected thinking_delta noise stripped, got:\n%s", live.Output)
	}
	for _, want := range []string{"Session ID: sess-42", "Tool Calls (3): read, grep", "Status: running"} {
		if !strings.Contains(live.Output, want) {
			t.Fatalf("expected %q in live summary, got:\n%s", want, live.Output)
		}
	}
	if live.TotalBytes != int64(raw.Len()) || live.NextOffset != int64(raw.Len()) {
		t.Fatalf("unexpected live summary offsets: total=%d next=%d want=%d", live.TotalBytes, live.NextOffset, raw.Len())
	}

	// Now simulate completion with cached renderedSummary (e.g. from FormatSummary + role footer)
	bt.mu.Lock()
	bt.info.Status = BGStatusCompleted
	bt.renderedSummary = "Session ID: sess-42\nStop Reason: stop\n\nFinal Output:\nVerdict: APPROVE (0 Blockers)"
	bt.mu.Unlock()
	close(bt.doneCh)

	doneRes, err := mgr.WaitBGWithOptions(context.Background(), bt.info.ID, 0, 0, WaitBGOptions{
		WaitTimeout: time.Second,
		OutputMode:  BGOutputModeRendered,
	})
	if err != nil {
		t.Fatalf("completed rendered wait failed: %v", err)
	}
	if !strings.Contains(doneRes.Output, "Verdict: APPROVE (0 Blockers)") {
		t.Fatalf("expected cached renderedSummary, got:\n%s", doneRes.Output)
	}

	// Truncation when maxBytes is smaller than summary
	truncRes, err := mgr.PollBGWithOptions(bt.info.ID, 0, 32, WaitBGOptions{OutputMode: BGOutputModeSummary})
	if err != nil {
		t.Fatalf("truncated summary poll failed: %v", err)
	}
	if !truncRes.Truncated || len(truncRes.Output) > 32 {
		t.Fatalf("expected truncated summary <= 32 bytes, got truncated=%v len=%d out=%q", truncRes.Truncated, len(truncRes.Output), truncRes.Output)
	}
}

func TestParsePiJSONLStreamOversizedLineAndAgentEnd(t *testing.T) {
	var raw bytes.Buffer
	raw.WriteString(`{"type":"session","id":"sess-99"}` + "\n")
	// Oversized line (> maxJSONLLineBytes) should be skipped without OOM
	raw.WriteString(`{"type":"message_update","blob":"` + strings.Repeat("A", maxJSONLLineBytes+1024) + `"}` + "\n")
	raw.WriteString(`{"type":"agent_end","messages":[{"role":"user","content":"hi"},{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"All checks clean."}]}]}` + "\n")

	summary, ok := parsePiJSONLStream(bytes.NewReader(raw.Bytes()), false)
	if !ok {
		t.Fatal("expected parsePiJSONLStream to succeed")
	}
	for _, want := range []string{"Session ID: sess-99", "Stop Reason: stop", "Final Output:\nAll checks clean."} {
		if !strings.Contains(summary, want) {
			t.Fatalf("expected %q in summary, got:\n%s", want, summary)
		}
	}
}

func TestBGTaskSummaryFallbackForNonJSONLAndShell(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})

	// Crash stderr on a review task (no JSONL events) falls back to tail
	crash := &bgTask{
		info: BGTaskInfo{
			ID:     "rev-crash",
			Kind:   BGTaskKindReview,
			Status: BGStatusFailed,
		},
		buf:    newLockedBuffer(1024, nil),
		doneCh: make(chan struct{}),
	}
	close(crash.doneCh)
	_, _ = crash.buf.Write([]byte("fatal: pi binary crashed\n"))

	// Shell task with output_mode=summary falls back to tail
	shell := &bgTask{
		info: BGTaskInfo{
			ID:     "bg-shell",
			Kind:   BGTaskKindShell,
			Status: BGStatusCompleted,
		},
		buf:    newLockedBuffer(1024, nil),
		doneCh: make(chan struct{}),
	}
	close(shell.doneCh)
	_, _ = shell.buf.Write([]byte("line1\nline2\nline3\n"))

	mgr.mu.Lock()
	mgr.tasks[crash.info.ID] = crash
	mgr.tasks[shell.info.ID] = shell
	mgr.mu.Unlock()

	crashRes, err := mgr.PollBGWithOptions(crash.info.ID, 0, 0, WaitBGOptions{OutputMode: BGOutputModeSummary})
	if err != nil || !strings.Contains(crashRes.Output, "fatal: pi binary crashed") {
		t.Fatalf("expected crash fallback tail, err=%v res=%+v", err, crashRes)
	}

	shellRes, err := mgr.PollBGWithOptions(shell.info.ID, 0, 0, WaitBGOptions{OutputMode: BGOutputModeSummary, TailBytes: 6})
	if err != nil || shellRes.Output != "line3\n" || !shellRes.Truncated {
		t.Fatalf("expected shell summary fallback tail 'line3\\n', err=%v res=%+v", err, shellRes)
	}
}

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
	for _, want := range []string{"Session ID: sess-42", "Tool Calls: read, grep", "Status: running"} {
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

func TestBGTaskSummaryIncrementalCachingAndPartialTrailingLine(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})
	logPath := filepath.Join(t.TempDir(), "rev-inc.log")
	initial := strings.Join([]string{
		`{"type":"session","id":"sess-inc-1"}`,
		`{"type":"tool_execution_start","toolName":"read"}`,
		`{"type":"message_update","assistantMessageEvent":{"type":"thinking_delta","delta":"noise"}}`,
		`{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"First pass"}]}}`,
	}, "\n") + "\n" + `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"Incomp`
	if err := os.WriteFile(logPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "rev-inc",
			Kind:    BGTaskKindReview,
			Status:  BGStatusRunning,
			LogPath: logPath,
		},
		buf:    newLockedBuffer(1024, nil),
		doneCh: make(chan struct{}),
	}
	_, _ = bt.buf.Write([]byte(initial))
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	// Poll 1: parses initial complete lines; leaves partial trailing line unread.
	res1, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{OutputMode: BGOutputModeSummary})
	if err != nil {
		t.Fatalf("poll 1 failed: %v", err)
	}
	if !strings.Contains(res1.Output, "Final Output:\nFirst pass") || !strings.Contains(res1.Output, "Tool Calls: read") {
		t.Fatalf("unexpected poll 1 output:\n%s", res1.Output)
	}
	if bt.liveSummary == nil || bt.liveSummary.parseRuns != 1 {
		t.Fatalf("expected parseRuns=1 after poll 1, got %+v", bt.liveSummary)
	}

	// Poll 2 with unchanged file: must hit cache without re-parsing.
	res2, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{OutputMode: BGOutputModeSummary})
	if err != nil {
		t.Fatalf("poll 2 failed: %v", err)
	}
	if res2.Output != res1.Output {
		t.Fatalf("poll 2 output mismatch: got %q want %q", res2.Output, res1.Output)
	}
	if bt.liveSummary.parseRuns != 1 {
		t.Fatalf("expected cache hit with parseRuns=1, got %d", bt.liveSummary.parseRuns)
	}

	// Complete the previously partial line and append a new tool call.
	suffix := `lete now complete"}]}}` + "\n" + `{"type":"tool_execution_start","toolName":"grep"}` + "\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := f.WriteString(suffix); err != nil {
		_ = f.Close()
		t.Fatalf("append suffix: %v", err)
	}
	_ = f.Close()
	_, _ = bt.buf.Write([]byte(suffix))

	// Poll 3: incrementally parses only the newly completed lines.
	res3, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{OutputMode: BGOutputModeSummary})
	if err != nil {
		t.Fatalf("poll 3 failed: %v", err)
	}
	if !strings.Contains(res3.Output, "Incomplete now complete") || !strings.Contains(res3.Output, "Tool Calls: read, grep") {
		t.Fatalf("expected completed partial line and grep tool call, got:\n%s", res3.Output)
	}
	if bt.liveSummary.parseRuns != 2 {
		t.Fatalf("expected parseRuns=2 after incremental append, got %d", bt.liveSummary.parseRuns)
	}
}

func TestBGTaskSummaryFallbackHonorsTailBytesAndExplicitMaxBytes(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})

	payload := strings.Repeat("x", defaultBGPollMaxBytes+4096) + "TAIL_MARKER"
	crash := &bgTask{
		info: BGTaskInfo{
			ID:     "rev-crash-tail",
			Kind:   BGTaskKindReview,
			Status: BGStatusFailed,
		},
		buf:    newLockedBuffer(len(payload)+1024, nil),
		doneCh: make(chan struct{}),
	}
	close(crash.doneCh)
	_, _ = crash.buf.Write([]byte(payload))

	mgr.mu.Lock()
	mgr.tasks[crash.info.ID] = crash
	mgr.mu.Unlock()

	// Review fallback honors tail_bytes when max_bytes is omitted (0).
	resTail, err := mgr.PollBGWithOptions(crash.info.ID, 0, 0, WaitBGOptions{
		OutputMode: BGOutputModeSummary,
		TailBytes:  len("TAIL_MARKER"),
	})
	if err != nil || resTail.Output != "TAIL_MARKER" || !resTail.Truncated {
		t.Fatalf("expected review fallback to honor tail_bytes=11, err=%v res=%+v", err, resTail)
	}

	// When max_bytes is omitted (0), tail_bytes > defaultBGPollMaxBytes is honored.
	largeTail := defaultBGPollMaxBytes + 100
	resLarge, err := mgr.PollBGWithOptions(crash.info.ID, 0, 0, WaitBGOptions{
		OutputMode: BGOutputModeSummary,
		TailBytes:  largeTail,
	})
	if err != nil || len(resLarge.Output) != largeTail {
		t.Fatalf("expected omitted max_bytes to allow tail_bytes=%d, err=%v len=%d", largeTail, err, len(resLarge.Output))
	}

	// When max_bytes is explicitly set to 32768, it caps tail_bytes > 32768 predictably.
	resCapped, err := mgr.PollBGWithOptions(crash.info.ID, 0, defaultBGPollMaxBytes, WaitBGOptions{
		OutputMode: BGOutputModeSummary,
		TailBytes:  largeTail,
	})
	if err != nil || len(resCapped.Output) != defaultBGPollMaxBytes {
		t.Fatalf("expected explicit max_bytes=32768 to cap tail_bytes=%d, err=%v len=%d", largeTail, err, len(resCapped.Output))
	}
}

func TestBGTaskRejectsNegativeOffsetAndSummaryOffsetInManagerAPI(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})
	if _, err := mgr.PollBG("any", -1, 0); err == nil {
		t.Fatal("expected PollBG to reject negative offset")
	}
	if _, err := mgr.PollBGAuthorized("any", -1, 0, nil); err == nil {
		t.Fatal("expected PollBGAuthorized to reject negative offset")
	}
	if _, err := mgr.PollBGWithOptions("any", -1, 0, WaitBGOptions{}); err == nil {
		t.Fatal("expected PollBGWithOptions to reject negative offset")
	}
	if _, err := mgr.WaitBGWithOptions(t.Context(), "any", -1, 0, WaitBGOptions{}); err == nil {
		t.Fatal("expected WaitBGWithOptions to reject negative offset")
	}
	if _, err := mgr.PollBGWithOptions("any", 10, 0, WaitBGOptions{OutputMode: BGOutputModeSummary}); err == nil {
		t.Fatal("expected PollBGWithOptions to reject offset > 0 with output_mode=summary")
	}
}

func TestBGTaskDefaultTailModeHonorsExplicitMaxBytesCap(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})
	payload := strings.Repeat("a", defaultBGPollMaxBytes+2048) + "END_TAIL"
	bt := &bgTask{
		info: BGTaskInfo{
			ID:     "bg-tail-cap",
			Kind:   BGTaskKindShell,
			Status: BGStatusCompleted,
		},
		buf:    newLockedBuffer(len(payload)+1024, nil),
		doneCh: make(chan struct{}),
	}
	close(bt.doneCh)
	_, _ = bt.buf.Write([]byte(payload))
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	// Explicit max_bytes smaller than tail_bytes caps default tail mode predictably.
	capped, err := mgr.PollBGWithOptions(bt.info.ID, 0, 16, WaitBGOptions{TailBytes: 128})
	if err != nil || len(capped.Output) != 16 || !strings.HasSuffix(capped.Output, "END_TAIL") {
		t.Fatalf("expected explicit max_bytes=16 to cap tail_bytes=128, err=%v len=%d out=%q", err, len(capped.Output), capped.Output)
	}

	// Omitted max_bytes (0) honors tail_bytes > defaultBGPollMaxBytes.
	bigTail := defaultBGPollMaxBytes + 64
	uncapped, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{TailBytes: bigTail})
	if err != nil || len(uncapped.Output) != bigTail {
		t.Fatalf("expected omitted max_bytes to honor tail_bytes=%d, err=%v len=%d", bigTail, err, len(uncapped.Output))
	}
}

func TestBGTaskSummaryNoEventLogFileCachesWithoutReParsing(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})
	logPath := filepath.Join(t.TempDir(), "rev-noevent.log")
	raw := "plain stderr line 1\nplain stderr line 2\n"
	if err := os.WriteFile(logPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "rev-noevent",
			Kind:    BGTaskKindReview,
			Status:  BGStatusFailed,
			LogPath: logPath,
		},
		buf:    newLockedBuffer(1024, nil),
		doneCh: make(chan struct{}),
	}
	close(bt.doneCh)
	_, _ = bt.buf.Write([]byte(raw))
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	for i := 0; i < 3; i++ {
		res, err := mgr.PollBGWithOptions(bt.info.ID, 0, 0, WaitBGOptions{
			OutputMode: BGOutputModeSummary,
			TailBytes:  20,
		})
		if err != nil {
			t.Fatalf("poll %d failed: %v", i, err)
		}
		if res.Output != "plain stderr line 2\n" || !res.Truncated {
			t.Fatalf("poll %d unexpected tail output: %+v", i, res)
		}
	}
	if bt.liveSummary == nil || bt.liveSummary.logPath != logPath || bt.liveSummary.parseRuns != 1 {
		t.Fatalf("expected file-backed cache with parseRuns=1 across 3 polls, got %+v", bt.liveSummary)
	}
}

func TestBGTaskSummaryTailBytesConsistentAcrossStructuredAndFallback(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})

	structuredText := strings.Repeat("S", defaultBGPollMaxBytes+4000)
	structured := &bgTask{
		info: BGTaskInfo{
			ID:     "rev-struct-bound",
			Kind:   BGTaskKindReview,
			Status: BGStatusCompleted,
		},
		buf:             newLockedBuffer(1024, nil),
		doneCh:          make(chan struct{}),
		renderedSummary: structuredText,
	}
	close(structured.doneCh)
	_, _ = structured.buf.Write([]byte("raw"))

	fallbackPayload := strings.Repeat("F", defaultBGPollMaxBytes+4000)
	fallback := &bgTask{
		info: BGTaskInfo{
			ID:     "rev-fallback-bound",
			Kind:   BGTaskKindReview,
			Status: BGStatusFailed,
		},
		buf:    newLockedBuffer(len(fallbackPayload)+1024, nil),
		doneCh: make(chan struct{}),
	}
	close(fallback.doneCh)
	_, _ = fallback.buf.Write([]byte(fallbackPayload))

	mgr.mu.Lock()
	mgr.tasks[structured.info.ID] = structured
	mgr.tasks[fallback.info.ID] = fallback
	mgr.mu.Unlock()

	cases := []struct {
		name      string
		maxBytes  int
		tailBytes int
		wantLen   int
	}{
		{"small_tail_omitted_max", 0, 1000, 1000},
		{"large_tail_omitted_max", 0, defaultBGPollMaxBytes + 512, defaultBGPollMaxBytes + 512},
		{"large_tail_explicit_default_max", defaultBGPollMaxBytes, defaultBGPollMaxBytes + 512, defaultBGPollMaxBytes},
		{"small_tail_explicit_large_max", defaultBGPollMaxBytes + 2000, 1000, 1000},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sRes, err := mgr.PollBGWithOptions(structured.info.ID, 0, tc.maxBytes, WaitBGOptions{
				OutputMode: BGOutputModeSummary,
				TailBytes:  tc.tailBytes,
			})
			if err != nil {
				t.Fatalf("structured poll failed: %v", err)
			}
			fRes, err := mgr.PollBGWithOptions(fallback.info.ID, 0, tc.maxBytes, WaitBGOptions{
				OutputMode: BGOutputModeSummary,
				TailBytes:  tc.tailBytes,
			})
			if err != nil {
				t.Fatalf("fallback poll failed: %v", err)
			}
			if len(sRes.Output) != tc.wantLen {
				t.Fatalf("structured len=%d want %d", len(sRes.Output), tc.wantLen)
			}
			if len(fRes.Output) != tc.wantLen {
				t.Fatalf("fallback len=%d want %d", len(fRes.Output), tc.wantLen)
			}
		})
	}
}

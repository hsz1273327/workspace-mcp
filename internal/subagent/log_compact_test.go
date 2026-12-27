package subagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func buildRealisticPiReviewStream(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer

	writeLine := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}

	writeLine(map[string]any{"type": "session", "id": "sess-review-235"})
	writeLine(map[string]any{"type": "agent_start"})
	writeLine(map[string]any{"type": "turn_start"})

	largePrompt := "Review diff:\n" + strings.Repeat("+// diff line context\n", 1000)
	userMsg := map[string]any{"role": "user", "content": largePrompt}
	writeLine(map[string]any{"type": "message_start", "message": userMsg})
	writeLine(map[string]any{"type": "message_end", "message": userMsg})

	// Simulate 1,200 streaming thinking_delta and text_delta frames.
	for i := 0; i < 1200; i++ {
		writeLine(map[string]any{
			"type": "message_update",
			"assistantMessageEvent": map[string]any{
				"type":  "thinking_delta",
				"delta": fmt.Sprintf("token-%d ", i),
			},
			"message": map[string]any{
				"role":    "assistant",
				"content": []any{map[string]any{"type": "thinking", "thinking": strings.Repeat("thought ", 40)}},
			},
		})
	}

	largeFileBody := strings.Repeat("package demo // 中文注释示例\n", 1200)
	writeLine(map[string]any{
		"type":       "tool_execution_start",
		"toolCallId": "tc-1",
		"toolName":   "read",
		"args":       map[string]any{"path": "internal/subagent/log_compact.go", "extra": strings.Repeat("a", 4000)},
	})
	writeLine(map[string]any{
		"type":       "tool_execution_update",
		"toolCallId": "tc-1",
		"delta":      "reading chunk...",
	})
	writeLine(map[string]any{
		"type":       "tool_execution_end",
		"toolCallId": "tc-1",
		"toolName":   "read",
		"isError":    false,
		"result":     map[string]any{"content": largeFileBody},
	})
	toolResultMsg := map[string]any{
		"role":    "toolResult",
		"content": []any{map[string]any{"type": "text", "text": largeFileBody}},
	}
	writeLine(map[string]any{"type": "message_end", "message": toolResultMsg})

	writeLine(map[string]any{
		"type":       "tool_execution_start",
		"toolCallId": "tc-2",
		"toolName":   "grep",
		"args":       map[string]any{"pattern": "CompactPiJSONLLine"},
	})
	writeLine(map[string]any{
		"type":       "tool_execution_end",
		"toolCallId": "tc-2",
		"toolName":   "grep",
		"isError":    true,
		"result":     map[string]any{"error": "permission denied"},
	})

	finalVerdict := "- **Verdict**: `APPROVE`\n- **Findings**:\n  - **Blocker**: None\n  - **Medium**: None\n- **Summary**: Clean compaction."
	finalAssistantMsg := map[string]any{
		"role": "assistant",
		"content": []any{
			map[string]any{
				"type":      "thinking",
				"thinking":  strings.Repeat("分析逻辑边界条件。", 120),
				"signature": strings.Repeat("SIGBASE64", 200),
			},
			map[string]any{
				"type":      "toolCall",
				"id":        "tc-1",
				"name":      "read",
				"arguments": map[string]any{"blob": strings.Repeat("z", 4000)},
			},
			map[string]any{
				"type": "text",
				"text": finalVerdict,
			},
		},
		"stopReason": "stop",
		"usage":      map[string]any{"input": 1200, "output": 350},
	}

	writeLine(map[string]any{"type": "message_end", "message": finalAssistantMsg})
	writeLine(map[string]any{
		"type":        "turn_end",
		"message":     finalAssistantMsg,
		"toolResults": []any{toolResultMsg, toolResultMsg, toolResultMsg},
	})

	// Giant agent_end repeating the entire history (>250 KB single line).
	history := []any{userMsg}
	for i := 0; i < 8; i++ {
		history = append(history, toolResultMsg)
	}
	history = append(history, finalAssistantMsg)
	writeLine(map[string]any{
		"type":     "agent_end",
		"messages": history,
	})

	return buf.Bytes()
}

func TestStreamLogCompactor_RealisticVolumeAndParserParity(t *testing.T) {
	raw := buildRealisticPiReviewStream(t)
	var compacted bytes.Buffer
	c := NewPiLogCompactor(&compacted)

	// Feed in awkward small chunks to exercise cross-chunk line reassembly.
	for off := 0; off < len(raw); {
		step := 137
		if off+step > len(raw) {
			step = len(raw) - off
		}
		if _, err := c.Write(raw[off : off+step]); err != nil {
			t.Fatalf("Write: %v", err)
		}
		off += step
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	rawParsed := ParsePiJSONL(raw)
	compactParsed := ParsePiJSONL(compacted.Bytes())
	if rawParsed.SessionID != compactParsed.SessionID ||
		rawParsed.FinalText != compactParsed.FinalText ||
		rawParsed.StopReason != compactParsed.StopReason ||
		rawParsed.ErrorMessage != compactParsed.ErrorMessage ||
		!reflect.DeepEqual(rawParsed.ToolCalls, compactParsed.ToolCalls) {
		t.Fatalf("parser mismatch:\nraw:     %+v\ncompact: %+v", rawParsed, compactParsed)
	}
	if got := ParseReviewVerdict(compactParsed.FinalText); got != "APPROVE" {
		t.Fatalf("ParseReviewVerdict = %q, want APPROVE", got)
	}

	ratio := float64(compacted.Len()) / float64(len(raw))
	if ratio > 0.10 {
		t.Fatalf("expected >90%% compaction reduction, raw=%d compacted=%d (ratio=%.3f)", len(raw), compacted.Len(), ratio)
	}

	// Verify no single line exceeds 16 KiB after compaction (down from >250 KiB agent_end).
	maxLine := 0
	for _, line := range bytes.Split(compacted.Bytes(), []byte{'\n'}) {
		if len(line) > maxLine {
			maxLine = len(line)
		}
		if !utf8.Valid(line) {
			t.Fatalf("compacted line contains invalid UTF-8: %q", string(line))
		}
	}
	if maxLine > 16*1024 {
		t.Fatalf("expected compacted max line <= 16 KiB, got %d bytes", maxLine)
	}
}

func TestStreamLogCompactor_PreservesErrorsNonJSONAndTrailingLine(t *testing.T) {
	input := strings.Join([]string{
		"stderr: panic: nil pointer dereference",
		`{"type":"message_update","delta":"drop me"}`,
		`{"type":"error","errorMessage":"provider rate limit exceeded"}`,
		`{"type":"custom_future_event","ok":true}`,
		`{"type":"session","id":"sess-no-newline"}`,
	}, "\n") // intentionally no trailing '\n'

	var out bytes.Buffer
	c := NewPiLogCompactor(&out)
	if _, err := c.Write([]byte(input)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"stderr: panic: nil pointer dereference",
		`"errorMessage":"provider rate limit exceeded"`,
		`"type":"custom_future_event"`,
		`"id":"sess-no-newline"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing expected content %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "message_update") {
		t.Fatalf("message_update should have been dropped:\n%s", got)
	}
	parsed := ParsePiJSONL(out.Bytes())
	if parsed.SessionID != "sess-no-newline" || parsed.ErrorMessage != "provider rate limit exceeded" {
		t.Fatalf("unexpected parsed output: %+v", parsed)
	}
}

func TestStreamLogCompactor_BoundedOverflowProtection(t *testing.T) {
	var out bytes.Buffer
	c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 512)

	// 1. Oversized droppable message_update -> completely dropped.
	hugeDelta := `{"type":"message_update","delta":"` + strings.Repeat("x", 2048) + `"}` + "\n"
	// 2. Oversized agent_end -> bounded JSON stub with exact byte count.
	hugeAgentEnd := `{"type":"agent_end","messages":["` + strings.Repeat("y", 2048) + `"]}` + "\n"
	// 3. Oversized non-JSON stderr with multi-byte Chinese characters -> valid UTF-8 truncated line.
	hugeStderr := "ERR: " + strings.Repeat("错误堆栈信息", 300) + "\n"

	for _, chunk := range []string{hugeDelta, hugeAgentEnd, hugeStderr} {
		if _, err := c.Write([]byte(chunk)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	got := out.String()
	if !strings.Contains(got, `"type":"message_update"`) || !strings.Contains(got, `"truncated":true`) {
		t.Fatalf("expected truncated message_update stub (never silently drop unvalidated overflow):\n%s", got)
	}
	if !strings.Contains(got, `"type":"agent_end"`) || !strings.Contains(got, `"truncated":true`) {
		t.Fatalf("expected truncated agent_end stub:\n%s", got)
	}
	if !strings.Contains(got, "ERR: ") || !strings.Contains(got, "[truncated ") {
		t.Fatalf("expected truncated non-JSON stderr line:\n%s", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("overflow output contains invalid UTF-8")
	}
}

func TestEngineNewLogCompactor_PreserveRawSwitch(t *testing.T) {
	eng, err := NewEngine(config.SubagentConfig{Enabled: true, Runtime: "direct"}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	var dst bytes.Buffer
	if c := eng.NewLogCompactor(&dst, true); c != nil {
		t.Fatalf("expected nil compactor when preserveRaw=true, got %T", c)
	}
	if c := eng.NewLogCompactor(&dst, false); c == nil {
		t.Fatalf("expected non-nil compactor when preserveRaw=false")
	}
}

func TestStreamLogCompactor_PreservesInterleavedStderrAndDropsValidStreamingEvents(t *testing.T) {
	var out bytes.Buffer
	c := newStreamLogCompactor(&out, CompactPiJSONLLine, 64*1024)

	// Complete message_update split across small chunks must be dropped cleanly.
	hugeUpdate := `{"type":"message_update","assistantMessageEvent":{"type":"thinking_delta","delta":"` + strings.Repeat("A", 8192) + `"}}` + "\n"
	for i := 0; i < len(hugeUpdate); i += 17 {
		end := i + 17
		if end > len(hugeUpdate) {
			end = len(hugeUpdate)
		}
		if _, err := c.Write([]byte(hugeUpdate[i:end])); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	// An incomplete message_update fragment interleaved with non-JSON stderr on a
	// merged stdout/stderr stream must NOT be silently dropped.
	if _, err := c.Write([]byte(`{"type":"message_update","delta":"partial`)); err != nil {
		t.Fatalf("Write partial update: %v", err)
	}
	if _, err := c.Write([]byte("ERROR: fatal stderr diagnostic\n")); err != nil {
		t.Fatalf("Write stderr: %v", err)
	}
	// Nested "type":"message_update" inside an agent_end must NOT trigger a false drop.
	nestedAgentEnd := `{"nested":{"type":"message_update"},"type":"agent_end","messages":[{"role":"assistant","content":[{"type":"text","text":"Verdict: APPROVE"}],"stopReason":"stop"}]}` + "\n"
	if _, err := c.Write([]byte(nestedAgentEnd)); err != nil {
		t.Fatalf("Write nestedAgentEnd: %v", err)
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if !bytes.Contains(out.Bytes(), []byte("ERROR: fatal stderr diagnostic")) {
		t.Fatalf("expected interleaved stderr diagnostic preserved, got %q", out.String())
	}
	parsed := ParsePiJSONL(out.Bytes())
	if !strings.Contains(parsed.FinalText, "Verdict: APPROVE") {
		t.Fatalf("expected nested agent_end verdict preserved, got %+v", parsed)
	}
}

func TestStreamLogCompactor_CRLFEmptyAssistantAndConcurrentWrites(t *testing.T) {
	var out bytes.Buffer
	c := NewPiLogCompactor(&out)

	// CRLF-terminated lines + user-only message_end + agent_end with no assistant message.
	input := "{\"type\":\"session\",\"id\":\"sess-crlf\"}\r\n" +
		"{\"type\":\"message_end\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\r\n" +
		"{\"type\":\"agent_end\",\"messages\":[{\"role\":\"user\",\"content\":\"only user\"}]}\r\n"
	if _, err := c.Write([]byte(input)); err != nil {
		t.Fatalf("Write CRLF: %v", err)
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	got := out.String()
	if strings.Contains(got, `"role":"user"`) {
		t.Fatalf("expected user-only message_end and agent_end user copies removed:\n%s", got)
	}
	if !strings.Contains(got, `"messages":[]`) {
		t.Fatalf("expected empty compacted messages array for assistant-free agent_end:\n%s", got)
	}
	if parsed := ParsePiJSONL(out.Bytes()); parsed.SessionID != "sess-crlf" {
		t.Fatalf("expected session id sess-crlf, got %q", parsed.SessionID)
	}

	// Concurrent Write + Flush safety under -race.
	var raceOut bytes.Buffer
	rc := NewPiLogCompactor(&raceOut)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			_, _ = rc.Write([]byte(`{"type":"message_update","delta":"x"}` + "\n"))
			_, _ = rc.Write([]byte(`{"type":"tool_execution_start","toolName":"read"}` + "\n"))
		}
	}()
	for i := 0; i < 25; i++ {
		_ = rc.Flush()
	}
	<-done
	if err := rc.Flush(); err != nil {
		t.Fatalf("final Flush: %v", err)
	}
}

func TestStreamLogCompactor_ReleasesBufferCapacityOnFlush(t *testing.T) {
	var out bytes.Buffer
	c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 128*1024)

	// Force c.buf to grow past maxRetainedCompactBufCap (64 KiB), plus an overflowed line.
	largeLine := `{"type":"session","id":"s-cap","pad":"` + strings.Repeat("P", 80*1024) + `"}` + "\n"
	overflowLine := `{"type":"agent_end","messages":[{"role":"user","content":"` + strings.Repeat("Q", 140*1024) + `"}]}` + "\n"
	if _, err := c.Write([]byte(largeLine)); err != nil {
		t.Fatalf("Write largeLine: %v", err)
	}
	if _, err := c.Write([]byte(overflowLine)); err != nil {
		t.Fatalf("Write overflowLine: %v", err)
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if cap(c.buf) != 0 || cap(c.overflowPrefix) != 0 {
		t.Fatalf("expected buffer capacities released after Flush, got buf=%d prefix=%d",
			cap(c.buf), cap(c.overflowPrefix))
	}
}

func TestStreamLogCompactor_OutputSizeBoundedAndNoHTMLEscapeBloat(t *testing.T) {
	t.Run("3 MiB assistant text block stays under 1 MiB compacted output ceiling", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		hugeText := "Verdict: APPROVE " + strings.Repeat("A", 3*1024*1024)
		line := `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"` + hugeText + `"}],"stopReason":"stop"}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("compacted line exceeded %d B ceiling: got %d B", maxCompactedOutputLineBytes, out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if !strings.HasPrefix(parsed.FinalText, "Verdict: APPROVE") {
			t.Fatalf("expected truncated assistant text prefix preserved, got len=%d", len(parsed.FinalText))
		}
	})

	t.Run("HTML-sensitive <>& characters do not expand to unicode escapes", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		line := `{"type":"tool_execution_start","toolCallId":"c1","toolName":"grep","args":{"expr":"a < b && c > d"}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		got := out.String()
		if strings.Contains(got, `\u003c`) || strings.Contains(got, `\u003e`) || strings.Contains(got, `\u0026`) {
			t.Fatalf("expected SetEscapeHTML(false) without unicode escapes, got: %s", got)
		}
	})

	t.Run("oversized session and error events under maxLineBytes are compacted", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		bigSession := `{"type":"session","id":"sess-big","meta":"` + strings.Repeat("M", 20*1024) + `"}` + "\n"
		bigError := `{"type":"error","errorMessage":"rate limit","trace":"` + strings.Repeat("T", 80*1024) + `"}` + "\n"
		if _, err := c.Write([]byte(bigSession + bigError)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > 2048 {
			t.Fatalf("expected oversized session+error compacted under 2 KiB, got %d B", out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.SessionID != "sess-big" || parsed.ErrorMessage != "rate limit" {
			t.Fatalf("unexpected parsed fields: %+v", parsed)
		}
	})
}

func TestStreamLogCompactor_EncodedBudgetAndMultiMiBStructuredCompaction(t *testing.T) {
	t.Run("escape-heavy text and many toolCall blocks preserve FinalText and StopReason under 1 MiB", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		// 512 KiB of quotes/backslashes/newlines expands to >1 MiB when JSON-encoded,
		// plus 300 toolCall blocks (~600 KiB). Both must stay under maxCompactedOutputLineBytes
		// without dropping FinalText or StopReason.
		escapeText := "VERDICT_HEAD " + strings.Repeat("\"\\\n", 200*1024)
		var blocks []any
		blocks = append(blocks, map[string]any{"type": "text", "text": escapeText, "extra_unknown_blob": strings.Repeat("Z", 100*1024)})
		for i := 0; i < 300; i++ {
			blocks = append(blocks, map[string]any{
				"type":      "toolCall",
				"id":        "tc",
				"name":      "read",
				"arguments": map[string]any{"path": strings.Repeat("a", 1500)},
			})
		}
		ev := map[string]any{
			"type": "message_end",
			"message": map[string]any{
				"role":       "assistant",
				"content":    blocks,
				"stopReason": "error",
			},
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if _, err := c.Write(append(raw, '\n')); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("compacted output exceeded 1 MiB ceiling: %d B", out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if !strings.HasPrefix(parsed.FinalText, "VERDICT_HEAD") {
			t.Fatalf("expected FinalText prefix preserved, got len=%d", len(parsed.FinalText))
		}
		if parsed.StopReason != "error" {
			t.Fatalf("expected StopReason=error preserved, got %q", parsed.StopReason)
		}
	})

	t.Run("5 MiB message_end with large toolCall arguments compacts cleanly and releases buffer", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		line := `{"type":"message_end","message":{"role":"assistant","content":[{"type":"toolCall","id":"tc-big","name":"write","arguments":{"content":"` +
			strings.Repeat("W", 5*1024*1024) +
			`"}},{"type":"text","text":"- **Verdict**: ` + "`APPROVE`" + `"}],"stopReason":"stop"}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if cap(c.buf) != 0 {
			t.Fatalf("expected large line buffer released immediately, got cap=%d", cap(c.buf))
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > 16*1024 {
			t.Fatalf("expected compacted 5 MiB message_end under 16 KiB, got %d B", out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" || parsed.StopReason != "stop" {
			t.Fatalf("expected Verdict=APPROVE and StopReason=stop, got %+v", parsed)
		}
	})

	t.Run("10 KiB error preserved verbatim; >64 KiB escape-heavy error and assistant errorMessage bounded under caps", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		mediumErr := `{"type":"error","errorMessage":"upstream 502","requestId":"req-42","stack":"` + strings.Repeat("S", 10*1024) + `"}` + "\n"
		if _, err := c.Write([]byte(mediumErr)); err != nil {
			t.Fatalf("Write mediumErr: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		got := out.String()
		if !strings.Contains(got, `"requestId":"req-42"`) || !strings.Contains(got, `"stack":"SSSS`) {
			t.Fatalf("expected <=64 KiB error event preserved verbatim, got len=%d", len(got))
		}

		// >64 KiB error event with BOTH escape-heavy errorMessage and error stays <=64 KiB total.
		var bigErrOut bytes.Buffer
		bc := NewPiLogCompactor(&bigErrOut)
		bigErrEv, err := json.Marshal(map[string]any{
			"type":         "error",
			"errorMessage": "ERR_HEAD " + strings.Repeat("\"\\\n", 40*1024),
			"error":        "DETAIL " + strings.Repeat("\"\\\n", 40*1024),
		})
		if err != nil {
			t.Fatalf("json.Marshal bigErrEv: %v", err)
		}
		if _, err := bc.Write(append(bigErrEv, '\n')); err != nil {
			t.Fatalf("Write bigErrEv: %v", err)
		}
		if err := bc.Flush(); err != nil {
			t.Fatalf("Flush bigErrEv: %v", err)
		}
		if bigErrOut.Len() > maxCompactErrorBytes+1 {
			t.Fatalf("expected compacted error event <= %d B, got %d B", maxCompactErrorBytes, bigErrOut.Len())
		}
		if !strings.Contains(bigErrOut.String(), `"truncated":true`) || !strings.Contains(bigErrOut.String(), `"original_bytes":`) {
			t.Fatalf("expected truncated/original_bytes metadata on >64 KiB error event")
		}
		if parsedErr := ParsePiJSONL(bigErrOut.Bytes()); !strings.HasPrefix(parsedErr.ErrorMessage, "ERR_HEAD ") {
			t.Fatalf("expected ErrorMessage prefix preserved, got len=%d", len(parsedErr.ErrorMessage))
		}

		// Assistant message_end with 512 KiB text + >64 KiB escape-heavy errorMessage stays <1 MiB
		// and preserves FinalText, StopReason, ErrorMessage prefix, and original_bytes.
		var assistOut bytes.Buffer
		ac := NewPiLogCompactor(&assistOut)
		assistEv, err := json.Marshal(map[string]any{
			"type": "message_end",
			"message": map[string]any{
				"role":         "assistant",
				"content":      []any{map[string]any{"type": "text", "text": "VERDICT_KEEP " + strings.Repeat("\"\\\n", 200*1024)}},
				"stopReason":   "error",
				"errorMessage": "ASSIST_ERR " + strings.Repeat("\"\\\n", 40*1024),
			},
		})
		if err != nil {
			t.Fatalf("json.Marshal assistEv: %v", err)
		}
		if _, err := ac.Write(append(assistEv, '\n')); err != nil {
			t.Fatalf("Write assistEv: %v", err)
		}
		if err := ac.Flush(); err != nil {
			t.Fatalf("Flush assistEv: %v", err)
		}
		if assistOut.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("expected compacted assistant message <= 1 MiB, got %d B", assistOut.Len())
		}
		if !strings.Contains(assistOut.String(), `"truncated":true`) || !strings.Contains(assistOut.String(), `"original_bytes":`) {
			t.Fatalf("expected truncated/original_bytes on truncated assistant errorMessage")
		}
		parsedAssist := ParsePiJSONL(assistOut.Bytes())
		if !strings.HasPrefix(parsedAssist.FinalText, "VERDICT_KEEP ") || parsedAssist.StopReason != "error" || !strings.HasPrefix(parsedAssist.ErrorMessage, "ASSIST_ERR ") {
			t.Fatalf("unexpected parsed assistant error event: FinalTextLen=%d StopReason=%q ErrPrefix=%q",
				len(parsedAssist.FinalText), parsedAssist.StopReason, parsedAssist.ErrorMessage[:min(20, len(parsedAssist.ErrorMessage))])
		}

		// Oversized >maxLineBytes error line trips OOM stub cleanly without panic or invalid JSON.
		var stubOut bytes.Buffer
		sc := newStreamLogCompactorWithLimit(&stubOut, CompactPiJSONLLine, 512)
		hugeErr := `{"type":"error","errorMessage":"` + strings.Repeat("E", 2048) + `"}` + "\n"
		if _, err := sc.Write([]byte(hugeErr)); err != nil {
			t.Fatalf("Write hugeErr: %v", err)
		}
		if err := sc.Flush(); err != nil {
			t.Fatalf("Flush hugeErr: %v", err)
		}
		if !strings.Contains(stubOut.String(), `"type":"error"`) || !strings.Contains(stubOut.String(), `"truncated":true`) {
			t.Fatalf("expected OOM error stub, got: %s", stubOut.String())
		}
	})

	t.Run("jsonArrayCount counts nested/large toolResults with zero heap allocations", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		turnEnd := `{"type":"turn_end","message":{"role":"assistant","content":[{"type":"text","text":"DONE"}],"stopReason":"toolUse"},"toolResults":[{"a":[1,2,{"k":"v,[]\"{}"}]},{"big":"` +
			strings.Repeat("R", 2*1024*1024) + `"},["nested",true,null]]}` + "\n"
		if _, err := c.Write([]byte(turnEnd)); err != nil {
			t.Fatalf("Write turnEnd: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush turnEnd: %v", err)
		}
		var got struct {
			ToolResultsCount int `json:"toolResultsCount"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &got); err != nil {
			t.Fatalf("Unmarshal turn_end: %v", err)
		}
		if got.ToolResultsCount != 3 {
			t.Fatalf("ToolResultsCount = %d, want 3", got.ToolResultsCount)
		}

		sample := []byte(`[{"a":"x,y,[]"},{"b":"` + strings.Repeat("Z", 1024*1024) + `"},3]`)
		var cnt jsonArrayCount
		allocs := testing.AllocsPerRun(5, func() {
			if err := cnt.UnmarshalJSON(sample); err != nil {
				t.Fatalf("UnmarshalJSON: %v", err)
			}
		})
		if cnt != 3 {
			t.Fatalf("cnt = %d, want 3", cnt)
		}
		if allocs != 0 {
			t.Fatalf("expected 0 allocs in jsonArrayCount.UnmarshalJSON, got %.1f", allocs)
		}
	})

	t.Run("compactRawJSONValue slices bytes before string conversion on multi-MiB payload", func(t *testing.T) {
		payload := append([]byte(`{"blob":"`), bytes.Repeat([]byte("X"), 4*1024*1024)...)
		payload = append(payload, []byte(`"}`)...)
		compacted := compactRawJSONValue(json.RawMessage(payload), maxCompactToolResultBytes)
		if len(compacted) == 0 || len(compacted) > 4096 {
			t.Fatalf("expected bounded preview under 4 KiB, got %d B", len(compacted))
		}
		if !bytes.Contains(compacted, []byte(`"original_bytes":`)) {
			t.Fatalf("expected original_bytes in compacted preview: %s", string(compacted))
		}
	})

	t.Run("oversized stopReason, role padding, toolName, and object content stay under 1 MiB", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		bigTool := `{"type":"tool_execution_start","toolCallId":"` + strings.Repeat("I", 1500*1024) +
			`","toolName":"` + strings.Repeat("N", 1500*1024) + `","args":{"ok":true}}` + "\n"
		bigAssist := `{"type":"message_end","message":{"role":"` + strings.Repeat(" ", 1200*1024) +
			`assistant","stopReason":"stop` + strings.Repeat("S", 1200*1024) +
			`","content":[{"type":"text","text":"KEEP_THIS_VERDICT"}]}}` + "\n"
		objContent := `{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":{"blob":"` +
			strings.Repeat("O", 1500*1024) + `"}}}` + "\n"

		for _, l := range []string{bigTool, bigAssist, objContent} {
			if _, err := c.Write([]byte(l)); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		for _, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte{'\n'}) {
			if len(line) > maxCompactedOutputLineBytes {
				t.Fatalf("compacted line exceeded 1 MiB: %d B", len(line))
			}
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.FinalText != "KEEP_THIS_VERDICT" || !strings.HasPrefix(parsed.StopReason, "stop") {
			t.Fatalf("expected FinalText and StopReason preserved, got %+v", parsed)
		}
	})

	t.Run("multi-text-block assistant message reserves budget for final verdict block", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)

		line := `{"type":"message_end","message":{"role":"assistant","content":[` +
			`{"type":"text","text":"` + strings.Repeat("A", 1200*1024) + `"},` +
			`{"type":"text","text":"- **Verdict**: ` + "`APPROVE`" + `"}` +
			`],"stopReason":"stop"}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("compacted line exceeded 1 MiB: %d B", out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" {
			t.Fatalf("expected final text block Verdict=APPROVE preserved, got tail=%q",
				parsed.FinalText[max(0, len(parsed.FinalText)-80):])
		}
	})

	t.Run("final text block with type key after byte 512 preserves verdict", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		line := `{"type":"message_end","message":{"role":"assistant","content":[` +
			`{"type":"text","text":"` + strings.Repeat("A", 1200*1024) + `"},` +
			`{"text":"` + strings.Repeat("R", 2048) + `\n- **Verdict**: ` + "`APPROVE`" + `","type":"text"}` +
			`],"stopReason":"stop"}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" {
			t.Fatalf("expected sorted-key final text block Verdict=APPROVE preserved")
		}
	})

	t.Run("many null content blocks are skipped and do not overflow 1 MiB ceiling", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		// ~7.5 MiB of null elements (1.5M blocks) right below the 8 MiB line cap.
		nulls := strings.Repeat("null,", 1500000)
		line := `{"type":"message_end","message":{"role":"assistant","content":[` + nulls +
			`{"type":"text","text":"` + strings.Repeat("V", 256*1024) + `\n- **Verdict**: ` + "`APPROVE`" + `"}` +
			`],"stopReason":"stop"}}` + "\n"
		lineBytes := []byte(line)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if _, err := c.Write(lineBytes); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		runtime.ReadMemStats(&after)
		// Ensure we stay far below the ~260-300 MB amplification of unmarshaling
		// 1.5M raw blocks into []json.RawMessage + []parsedBlock.
		if allocDelta := after.TotalAlloc - before.TotalAlloc; allocDelta > 48*1024*1024 {
			t.Fatalf("excessive allocation for 7.5 MiB null-heavy content array: %d bytes", allocDelta)
		}
		if out.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("compacted line exceeded 1 MiB: %d B", out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" {
			t.Fatalf("expected FinalText verdict preserved with 1.5M null blocks")
		}
	})

	t.Run("excessive non-null content blocks are capped while preserving final text block", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		blocks := strings.Repeat(`{"type":"thinking","thinking":"x"},`, 5000)
		line := `{"type":"message_end","message":{"role":"assistant","content":[` + blocks +
			`{"type":"text","text":"- **Verdict**: ` + "`APPROVE`" + `"}` +
			`],"stopReason":"stop"}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("compacted line exceeded 1 MiB: %d B", out.Len())
		}
		if !bytes.Contains(out.Bytes(), []byte(`"omitted_blocks":`)) {
			t.Fatalf("expected omitted_blocks marker when content exceeds block cap")
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" {
			t.Fatalf("expected final text verdict preserved after 5000 thinking blocks")
		}
	})

	t.Run("agent_end with 1.5M null messages avoids slice allocation amplification", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		// ~7.5 MiB of null elements in top-level messages right below the 8 MiB cap.
		nulls := strings.Repeat("null,", 1500000)
		line := `{"type":"agent_end","messages":[` + nulls +
			`{"role":"user","content":"ignored"},` +
			`{"role":"assistant","content":[{"type":"text","text":"- **Verdict**: ` + "`APPROVE`" + `"}],"stopReason":"stop"}` +
			`]}` + "\n"
		lineBytes := []byte(line)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if _, err := c.Write(lineBytes); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		runtime.ReadMemStats(&after)
		if allocDelta := after.TotalAlloc - before.TotalAlloc; allocDelta > 48*1024*1024 {
			t.Fatalf("excessive allocation for 7.5 MiB null-heavy agent_end.messages: %d bytes", allocDelta)
		}
		if out.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("compacted line exceeded 1 MiB: %d B", out.Len())
		}
		var got struct {
			OriginalMessageCount int `json:"original_message_count"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &got); err != nil {
			t.Fatalf("invalid compacted agent_end JSON: %v", err)
		}
		if got.OriginalMessageCount != 1500002 {
			t.Fatalf("expected original_message_count=1500002, got %d", got.OriginalMessageCount)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" {
			t.Fatalf("expected agent_end assistant verdict preserved with 1.5M null messages")
		}
	})

	t.Run("oversized untyped JSON preserves ParsePiJSONL raw-fallback parity", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		rawLine := `{"error":"boom","payload":"` + strings.Repeat("Z", 8192) + `"}` + "\n"
		if _, err := c.Write([]byte(rawLine)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if bytes.Contains(out.Bytes(), []byte(`"type":`)) {
			t.Fatalf("expected untyped JSON stub to omit synthetic type field, got %q", out.String())
		}
		rawParsed := ParsePiJSONL([]byte(rawLine))
		compactParsed := ParsePiJSONL(out.Bytes())
		if rawParsed.EventCount != 0 || compactParsed.EventCount != 0 {
			t.Fatalf("expected EventCount==0 parity for untyped JSON, got raw=%d compact=%d",
				rawParsed.EventCount, compactParsed.EventCount)
		}
		if compactParsed.FinalText == "" {
			t.Fatalf("expected non-empty raw-fallback FinalText for compacted untyped JSON")
		}
		if out.Len() > 256 {
			t.Fatalf("expected compact untyped JSON stub under 256 B, got %d B", out.Len())
		}
	})

	t.Run("oversized final assistant text block preserves trailing verdict", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		line := `{"type":"message_end","message":{"role":"assistant","content":[` +
			`{"type":"text","text":"` + strings.Repeat("B", 700*1024) + `\n- **Verdict**: ` + "`APPROVE`" + `"}` +
			`],"stopReason":"stop"}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > maxCompactedOutputLineBytes+1 {
			t.Fatalf("compacted line exceeded 1 MiB: %d B", out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" {
			t.Fatalf("expected trailing Verdict=APPROVE preserved after head+tail truncation, got tail=%q",
				parsed.FinalText[max(0, len(parsed.FinalText)-80):])
		}
	})

	t.Run("agent_end skips malformed trailing assistant and keeps earlier valid one", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		line := `{"type":"agent_end","messages":[` +
			`{"role":"assistant","content":[{"type":"text","text":"- **Verdict**: ` + "`APPROVE`" + `"}],"stopReason":"stop"},` +
			`{"role":"assistant","content":"bad","stopReason":12345}` +
			`]}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if ParseReviewVerdict(parsed.FinalText) != "APPROVE" {
			t.Fatalf("expected earlier valid assistant verdict preserved, got %+v", parsed)
		}
	})

	t.Run("duplicate type key uses last-key-wins semantics like encoding/json", func(t *testing.T) {
		line := []byte(`{"type":"message_update","type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"kept verdict"}],"stopReason":"stop"}}`)
		got, keep := CompactPiJSONLLine(line)
		if !keep || len(got) == 0 {
			t.Fatalf("expected duplicate type ending in message_end to be retained, got keep=%v", keep)
		}
		parsed := ParsePiJSONL(got)
		if parsed.FinalText != "kept verdict" {
			t.Fatalf("expected FinalText=%q, got %+v", "kept verdict", parsed)
		}
	})

	t.Run("overflow line with droppable prefix emits bounded stub instead of silent drop", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		payload := `{"type":"message_update","delta":"` + strings.Repeat("x", defaultMaxCompactLineBytes+128) + `"} stderr panic` + "\n"
		if _, err := c.Write([]byte(payload)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() == 0 {
			t.Fatalf("expected bounded truncation stub for unvalidated overflow line, got empty output")
		}
		if out.Len() > 256 {
			t.Fatalf("expected tiny stub (<256 B), got %d B: %s", out.Len(), out.String())
		}
		if !bytes.Contains(out.Bytes(), []byte(`"truncated":true`)) {
			t.Fatalf("expected truncated:true stub, got %s", out.String())
		}
	})

	t.Run("oversized unknown type and whitespace-only type emit bounded stubs", func(t *testing.T) {
		var out bytes.Buffer
		c := NewPiLogCompactor(&out)
		bigUnknownType := `{"type":"` + strings.Repeat("U", 500*1024) + `","payload":"x"}` + "\n"
		whitespaceType := `{"type":"   ","payload":"` + strings.Repeat("W", 20*1024) + `"}` + "\n"
		if _, err := c.Write([]byte(bigUnknownType + whitespaceType)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > 1024 {
			t.Fatalf("expected bounded unknown/whitespace-type stubs under 1 KiB, got %d B", out.Len())
		}
	})
}

package subagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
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
	if strings.Contains(got, "message_update") {
		t.Fatalf("oversized message_update should be dropped:\n%s", got)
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

func TestStreamLogCompactor_EarlyDropsWithoutBufferingOrUnmarshaling(t *testing.T) {
	var out bytes.Buffer
	compactCalls := 0
	c := newStreamLogCompactor(&out, func(line []byte) ([]byte, bool) {
		compactCalls++
		return CompactPiJSONLLine(line)
	}, ShouldDropPiJSONLPrefix, 1024)

	// Feed a large message_update across multiple small chunks; early-drop should
	// discard every fragment without buffering into c.buf or calling compactLine.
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
	// Nested "type":"message_update" inside an agent_end must NOT trigger a false drop.
	nestedAgentEnd := `{"nested":{"type":"message_update"},"type":"agent_end","messages":[{"role":"assistant","content":[{"type":"text","text":"Verdict: APPROVE"}],"stopReason":"stop"}]}` + "\n"
	if _, err := c.Write([]byte(nestedAgentEnd)); err != nil {
		t.Fatalf("Write nestedAgentEnd: %v", err)
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if compactCalls != 1 {
		t.Fatalf("expected compactLine called exactly once (only for agent_end), got %d", compactCalls)
	}
	parsed := ParsePiJSONL(out.Bytes())
	if !strings.Contains(parsed.FinalText, "Verdict: APPROVE") {
		t.Fatalf("expected nested agent_end verdict preserved, got %+v", parsed)
	}
}

func TestStreamLogCompactor_OverflowRecoversFinalVerdictAndError(t *testing.T) {
	var out bytes.Buffer
	c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 512)

	// Oversized agent_end (>512 B limit) with final assistant Verdict at the tail.
	oversizedAgentEnd := `{"type":"agent_end","messages":[{"role":"user","content":"` +
		strings.Repeat("U", 2048) +
		`"},{"role":"assistant","content":[{"type":"thinking","thinking":"` +
		strings.Repeat("T", 2048) +
		`"},{"type":"text","text":"- **Verdict**: ` + "`APPROVE`" + `\n\n- **Findings**\n\n  **Blocker**\n  - None"}],"stopReason":"stop"}]}` + "\n"

	// Oversized message_end carrying an errorMessage at the tail.
	oversizedErrMsg := `{"type":"message_end","message":{"role":"assistant","content":[{"type":"thinking","thinking":"` +
		strings.Repeat("E", 2048) +
		`"}],"stopReason":"error","errorMessage":"context window exceeded"}}` + "\n"

	if _, err := c.Write([]byte(oversizedAgentEnd)); err != nil {
		t.Fatalf("Write oversizedAgentEnd: %v", err)
	}
	if _, err := c.Write([]byte(oversizedErrMsg)); err != nil {
		t.Fatalf("Write oversizedErrMsg: %v", err)
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	parsed := ParsePiJSONL(out.Bytes())
	if !strings.Contains(parsed.FinalText, "**Verdict**: `APPROVE`") {
		t.Fatalf("expected recovered Verdict from overflowed agent_end, got FinalText=%q\nraw:\n%s", parsed.FinalText, out.String())
	}
	if parsed.ErrorMessage != "context window exceeded" {
		t.Fatalf("expected recovered errorMessage from overflowed message_end, got %q", parsed.ErrorMessage)
	}
	if verdict := ParseReviewVerdict(parsed.FinalText); verdict != "APPROVE" {
		t.Fatalf("ParseReviewVerdict(%q) = %q, want APPROVE", parsed.FinalText, verdict)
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

func TestStreamLogCompactor_OverflowDoesNotMisattributeToolResultsOrNonAssistant(t *testing.T) {
	var out bytes.Buffer
	c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 512)

	// 1. Overflowed turn_end where assistant has only thinking, followed by toolResults with "text".
	overflowTurnEndNoText := `{"type":"turn_end","message":{"role":"assistant","content":[{"type":"thinking","thinking":"` +
		strings.Repeat("T", 1024) +
		`"}]},"toolResults":[{"role":"toolResult","content":[{"type":"text","text":"TOOL_OUTPUT_MUST_NOT_BECOME_FINAL_TEXT"}]}]}` + "\n"

	// 2. Overflowed non-assistant message_end (role: toolResult).
	overflowToolMsgEnd := `{"type":"message_end","message":{"role":"toolResult","content":[{"type":"text","text":"` +
		strings.Repeat("F", 1024) + ` TOOL_RESULT_END"}]}}` + "\n"

	// 3. Overflowed turn_end where assistant DOES have text AND trailing toolResults also has text.
	overflowTurnEndWithText := `{"type":"turn_end","message":{"role":"assistant","content":[{"type":"thinking","thinking":"` +
		strings.Repeat("K", 1024) +
		`"},{"type":"text","text":"ASSISTANT_REAL_TEXT"}],"stopReason":"toolUse"},"toolResults":[{"role":"toolResult","content":[{"type":"text","text":"TRAILING_TOOL_TEXT"}]}]}` + "\n"

	for _, line := range []string{overflowTurnEndNoText, overflowToolMsgEnd} {
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	parsedNoText := ParsePiJSONL(out.Bytes())
	if parsedNoText.FinalText != "" {
		t.Fatalf("expected empty FinalText for toolResult-only overflowed events, got %q\nraw:\n%s", parsedNoText.FinalText, out.String())
	}

	var out2 bytes.Buffer
	c2 := newStreamLogCompactorWithLimit(&out2, CompactPiJSONLLine, 512)
	if _, err := c2.Write([]byte(overflowTurnEndWithText)); err != nil {
		t.Fatalf("Write overflowTurnEndWithText: %v", err)
	}
	if err := c2.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	parsedWithText := ParsePiJSONL(out2.Bytes())
	if parsedWithText.FinalText != "ASSISTANT_REAL_TEXT" {
		t.Fatalf("expected ASSISTANT_REAL_TEXT (not trailing toolResults), got %q\nraw:\n%s", parsedWithText.FinalText, out2.String())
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
	if cap(c.buf) != 0 || cap(c.overflowTail) != 0 || cap(c.overflowPrefix) != 0 {
		t.Fatalf("expected buffer capacities released after Flush, got buf=%d tail=%d prefix=%d",
			cap(c.buf), cap(c.overflowTail), cap(c.overflowPrefix))
	}
}

func TestStreamLogCompactor_OverflowStructuralParity(t *testing.T) {
	t.Run("multiple text blocks and nested toolCall arguments with text/role", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 512)

		line := `{"type":"agent_end","messages":[{"role":"user","content":"` +
			strings.Repeat("U", 1024) +
			`"},{"role":"assistant","content":[` +
			`{"type":"text","text":"- **Verdict**: ` + "`APPROVE`" + `"},` +
			`{"type":"toolCall","id":"c1","name":"grep","arguments":{"text":"SPOOFED_ARG_TEXT","role":"user","nested":{"role":"assistant","text":"SPOOFED_NESTED"}}},` +
			`{"type":"text","text":"- **Summary**: Looks good."}` +
			`],"stopReason":"stop"}]}` + "\n"

		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if !strings.Contains(parsed.FinalText, "**Verdict**: `APPROVE`") || !strings.Contains(parsed.FinalText, "Looks good.") {
			t.Fatalf("expected both text blocks joined in order, got %q", parsed.FinalText)
		}
		if strings.Contains(parsed.FinalText, "SPOOFED") {
			t.Fatalf("nested toolCall arguments leaked into FinalText: %q", parsed.FinalText)
		}
	})

	t.Run("plain string content in overflowed message_end", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 512)

		line := `{"type":"agent_end","messages":[{"role":"user","content":"` +
			strings.Repeat("P", 1024) +
			`"},{"role":"assistant","content":"Plain string verdict: APPROVE","stopReason":"stop"}]}` + "\n"

		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.FinalText != "Plain string verdict: APPROVE" {
			t.Fatalf("expected plain string content preserved, got %q", parsed.FinalText)
		}
	})

	t.Run("stopReason-only error assistant message preserves stopReason", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 512)

		line := `{"type":"agent_end","messages":[{"role":"user","content":"` +
			strings.Repeat("S", 1024) +
			`"},{"role":"assistant","content":[],"stopReason":"error"}]}` + "\n"

		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.StopReason != "error" {
			t.Fatalf("expected StopReason=error preserved on stopReason-only overflow, got %q (raw: %s)", parsed.StopReason, out.String())
		}
	})

	t.Run("overflowed error, tool_execution_start, and session preserve parser fields", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 512)

		sessionLine := `{"type":"session","id":"sess-overflow-1","pad":"` + strings.Repeat("A", 1024) + `"}` + "\n"
		toolLine := `{"type":"tool_execution_start","toolCallId":"tc-1","toolName":"grep","args":{"big":"` + strings.Repeat("B", 1024) + `"}}` + "\n"
		errLine := `{"type":"error","errorMessage":"upstream socket reset","detail":"` + strings.Repeat("C", 1024) + `"}` + "\n"

		for _, l := range []string{sessionLine, toolLine, errLine} {
			if _, err := c.Write([]byte(l)); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.SessionID != "sess-overflow-1" {
			t.Fatalf("expected SessionID=sess-overflow-1, got %q", parsed.SessionID)
		}
		if len(parsed.ToolCalls) != 1 || parsed.ToolCalls[0] != "grep" {
			t.Fatalf("expected ToolCalls=[grep], got %v", parsed.ToolCalls)
		}
		if parsed.ErrorMessage != "upstream socket reset" {
			t.Fatalf("expected ErrorMessage='upstream socket reset', got %q", parsed.ErrorMessage)
		}
	})
}

func TestStreamLogCompactor_OverflowHeadTurnEndAndPartialTailAntiSpoof(t *testing.T) {
	t.Run("turn_end with small assistant message in head and >256 KiB toolResults in tail", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 1024)

		line := `{"type":"turn_end","message":{"role":"assistant","content":[{"type":"text","text":"HEAD_ASSISTANT_VERDICT"}],"stopReason":"toolUse"},"toolResults":[{"role":"toolResult","content":[{"type":"text","text":"` +
			strings.Repeat("R", 300*1024) + ` TAIL_TOOL_TEXT"}]}]}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.FinalText != "HEAD_ASSISTANT_VERDICT" {
			t.Fatalf("expected HEAD_ASSISTANT_VERDICT from head message, got %q (raw: %s)", parsed.FinalText, out.String())
		}
	})

	t.Run(">256 KiB partial tail with spoofed nested role/text/stopReason in toolCall arguments", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 4096)

		// Construct an agent_end whose final assistant message exceeds 256 KiB so its
		// opening '{' falls BEFORE the 256 KiB tail window, while nested toolCall.arguments
		// inside the tail contains spoofed role/text/stopReason/errorMessage keys.
		line := `{"type":"agent_end","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"` +
			strings.Repeat("H", 300*1024) +
			`"},{"type":"toolCall","id":"c1","name":"grep","arguments":{"role":"assistant","text":"SPOOFED_VERDICT","stopReason":"error","errorMessage":"SPOOFED_ERR"}}],"stopReason":"stop"}]}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if strings.Contains(parsed.FinalText, "SPOOFED") || parsed.StopReason == "error" || strings.Contains(parsed.ErrorMessage, "SPOOFED") {
			t.Fatalf("spoofed nested keys leaked from >256 KiB partial tail: %+v\nraw:\n%s", parsed, out.String())
		}
	})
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
		bigError := `{"type":"error","errorMessage":"rate limit","trace":"` + strings.Repeat("T", 20*1024) + `"}` + "\n"
		if _, err := c.Write([]byte(bigSession + bigError)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if out.Len() > 1024 {
			t.Fatalf("expected big session+error compacted under 1 KiB, got %d B", out.Len())
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.SessionID != "sess-big" || parsed.ErrorMessage != "rate limit" {
			t.Fatalf("unexpected parsed fields: %+v", parsed)
		}
	})
}

func TestStreamLogCompactor_EncodedBudgetToolEndAndTrailingToolResultAgentEnd(t *testing.T) {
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

	t.Run("overflowed tool_execution_end preserves toolName, toolCallId, isError, and preview", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 1024)

		line := `{"type":"tool_execution_end","toolCallId":"call-99","toolName":"grep","isError":true,"result":{"content":[{"type":"text","text":"MATCH_PREFIX ` +
			strings.Repeat("X", 80*1024) + `"}]}}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		var got struct {
			Type       string          `json:"type"`
			ToolCallID string          `json:"toolCallId"`
			ToolName   string          `json:"toolName"`
			IsError    bool            `json:"isError"`
			Result     json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &got); err != nil {
			t.Fatalf("Unmarshal: %v (raw: %s)", err, out.String())
		}
		if got.Type != "tool_execution_end" || got.ToolCallID != "call-99" || got.ToolName != "grep" || !got.IsError {
			t.Fatalf("unexpected tool_execution_end metadata: %+v", got)
		}
		if !strings.Contains(string(got.Result), "MATCH_PREFIX") {
			t.Fatalf("expected bounded result preview containing MATCH_PREFIX, got %s", string(got.Result))
		}
	})

	t.Run("overflowed agent_end with trailing toolResult recovers preceding assistant message", func(t *testing.T) {
		var out bytes.Buffer
		c := newStreamLogCompactorWithLimit(&out, CompactPiJSONLLine, 1024)

		line := `{"type":"agent_end","messages":[{"role":"user","content":"` +
			strings.Repeat("U", 2048) +
			`"},{"role":"assistant","content":[{"type":"text","text":"PRECEDING_ASSISTANT_VERDICT"}],"stopReason":"stop"},{"role":"toolResult","content":[{"type":"text","text":"TRAILING_TOOL_RESULT"}]}]}` + "\n"
		if _, err := c.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		parsed := ParsePiJSONL(out.Bytes())
		if parsed.FinalText != "PRECEDING_ASSISTANT_VERDICT" {
			t.Fatalf("expected PRECEDING_ASSISTANT_VERDICT, got %q (raw: %s)", parsed.FinalText, out.String())
		}
		if parsed.StopReason != "stop" {
			t.Fatalf("expected StopReason=stop, got %q", parsed.StopReason)
		}
	})
}

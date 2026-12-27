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

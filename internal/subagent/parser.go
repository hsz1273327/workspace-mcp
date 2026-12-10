package subagent

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ParsedOutput captures structured fields extracted from a `pi --mode json` JSONL event stream.
type ParsedOutput struct {
	SessionID    string
	FinalText    string
	StopReason   string
	ErrorMessage string
	ToolCalls    []string
	EventCount   int
}

type piEventEnvelope struct {
	Type         string          `json:"type"`
	ID           string          `json:"id"`
	ToolName     string          `json:"toolName"`
	Error        string          `json:"error"`
	ErrorMessage string          `json:"errorMessage"`
	Message      json.RawMessage `json:"message"`
	Messages     json.RawMessage `json:"messages"`
}

type piMessage struct {
	Role         string          `json:"role"`
	Content      json.RawMessage `json:"content"`
	StopReason   string          `json:"stopReason"`
	ErrorMessage string          `json:"errorMessage"`
}

type piContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ParsePiJSONL parses LF-delimited JSONL output emitted by `pi --mode json`.
// When no valid JSONL events are present (for example on crash stderr or plain print output),
// FinalText falls back to the trimmed raw output so diagnostics are preserved.
func ParsePiJSONL(raw []byte) ParsedOutput {
	var out ParsedOutput
	if len(raw) == 0 {
		return out
	}

	lines := bytes.Split(raw, []byte{'\n'})
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue
		}
		var env piEventEnvelope
		if err := json.Unmarshal(trimmed, &env); err != nil || env.Type == "" {
			continue
		}
		out.EventCount++

		switch env.Type {
		case "session":
			if id := strings.TrimSpace(env.ID); id != "" {
				out.SessionID = id
			}
		case "tool_execution_start":
			if name := strings.TrimSpace(env.ToolName); name != "" {
				out.ToolCalls = append(out.ToolCalls, name)
			}
		case "message_end", "turn_end":
			if len(env.Message) > 0 {
				applyAssistantMessage(env.Message, &out)
			}
		case "agent_end":
			if len(env.Messages) > 0 {
				var msgs []json.RawMessage
				if err := json.Unmarshal(env.Messages, &msgs); err == nil {
					for i := len(msgs) - 1; i >= 0; i-- {
						if applyAssistantMessage(msgs[i], &out) {
							break
						}
					}
				}
			}
		case "error":
			if msg := strings.TrimSpace(env.ErrorMessage); msg != "" {
				out.ErrorMessage = msg
			} else if msg := strings.TrimSpace(env.Error); msg != "" {
				out.ErrorMessage = msg
			}
		}
	}

	if out.EventCount == 0 {
		out.FinalText = strings.TrimSpace(string(raw))
	}
	return out
}

func applyAssistantMessage(raw json.RawMessage, out *ParsedOutput) bool {
	var msg piMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(msg.Role), "assistant") {
		return false
	}
	if text := extractMessageText(msg.Content); text != "" {
		out.FinalText = text
	}
	if sr := strings.TrimSpace(msg.StopReason); sr != "" {
		out.StopReason = sr
	}
	if em := strings.TrimSpace(msg.ErrorMessage); em != "" {
		out.ErrorMessage = em
	}
	return true
}

func extractMessageText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if trimmed[0] == '[' {
		var blocks []piContentBlock
		if err := json.Unmarshal(trimmed, &blocks); err != nil {
			return ""
		}
		var parts []string
		for _, b := range blocks {
			if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
				parts = append(parts, b.Text)
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	}
	return ""
}

// FormatSubagentSummary parses a `pi --mode json` JSONL stream and renders a concise,
// human- and agent-readable summary (session_id, stop_reason, tool_calls, error, final_text)
// suitable for async completion notification emails and poll_bg footers.
func FormatSubagentSummary(raw []byte) string {
	parsed := ParsePiJSONL(raw)
	if parsed.SessionID == "" && parsed.StopReason == "" && len(parsed.ToolCalls) == 0 && parsed.ErrorMessage == "" && parsed.FinalText == "" {
		return ""
	}
	var b strings.Builder
	if parsed.SessionID != "" {
		b.WriteString("Session ID: ")
		b.WriteString(parsed.SessionID)
		b.WriteString("\n")
	}
	if parsed.StopReason != "" {
		b.WriteString("Stop Reason: ")
		b.WriteString(parsed.StopReason)
		b.WriteString("\n")
	}
	if len(parsed.ToolCalls) > 0 {
		seen := make(map[string]struct{}, len(parsed.ToolCalls))
		unique := make([]string, 0, len(parsed.ToolCalls))
		for _, tc := range parsed.ToolCalls {
			if _, ok := seen[tc]; !ok {
				seen[tc] = struct{}{}
				unique = append(unique, tc)
			}
		}
		b.WriteString("Tool Calls: ")
		b.WriteString(strings.Join(unique, ", "))
		b.WriteString("\n")
	}
	if parsed.ErrorMessage != "" {
		b.WriteString("Error: ")
		b.WriteString(parsed.ErrorMessage)
		b.WriteString("\n")
	}
	if parsed.FinalText != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Final Output:\n")
		b.WriteString(parsed.FinalText)
	}
	return strings.TrimSpace(b.String())
}

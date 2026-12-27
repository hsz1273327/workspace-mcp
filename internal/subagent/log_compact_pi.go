package subagent

import (
	"bytes"
	"encoding/json"
	"strings"
)

func isDroppablePiEventType(evType string) bool {
	switch evType {
	case "message_update", "tool_execution_update", "message_start", "turn_start", "agent_start":
		return true
	default:
		return false
	}
}

// ShouldDropPiJSONLPrefix returns true when a bounded JSONL line prefix has a
// top-level "type" field matching a droppable high-frequency pi streaming event.
func ShouldDropPiJSONLPrefix(prefix []byte) bool {
	trimmed := bytes.TrimLeft(prefix, " \t\r")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	return isDroppablePiEventType(probeJSONEventType(trimmed))
}

type piCompactEnvelope struct {
	Type        string            `json:"type"`
	ToolCallID  string            `json:"toolCallId"`
	ToolName    string            `json:"toolName"`
	Args        json.RawMessage   `json:"args"`
	Result      json.RawMessage   `json:"result"`
	IsError     bool              `json:"isError"`
	Message     json.RawMessage   `json:"message"`
	Messages    []json.RawMessage `json:"messages"`
	ToolResults []json.RawMessage `json:"toolResults"`
}

// CompactPiJSONLLine filters high-frequency `pi --mode json` streaming deltas and
// compacts duplicated conversation/tool-result snapshots while preserving 100%
// compatibility with ParsePiJSONL, FormatSummary, and ParseReviewVerdict.
func CompactPiJSONLLine(line []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil, false
	}
	//Why: Preserve non-JSON lines (stderr, crash stack traces, plain fallback text)
	// verbatim so diagnostics are never lost.
	if trimmed[0] != '{' {
		return line, true
	}
	//Why: Short-circuit droppable streaming events before full json.Unmarshal so
	// even direct callers avoid allocating/decoding high-frequency delta payloads.
	if isDroppablePiEventType(probeJSONEventType(trimmed)) {
		return nil, false
	}

	var env piCompactEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil || strings.TrimSpace(env.Type) == "" {
		return line, true
	}

	switch env.Type {
	case "session", "error":
		return trimmed, true
	case "message_update", "tool_execution_update", "message_start", "turn_start", "agent_start":
		return nil, false
	case "tool_execution_start":
		return compactPiToolStart(env, trimmed), true
	case "tool_execution_end":
		return compactPiToolEnd(env, trimmed), true
	case "message_end":
		return compactPiMessageEnd(env, trimmed)
	case "turn_end":
		return compactPiTurnEnd(env, trimmed)
	case "agent_end":
		return compactPiAgentEnd(env, trimmed), true
	default:
		if len(trimmed) <= maxCompactUnknownEventBytes {
			return trimmed, true
		}
		stub, err := marshalCompactedStub(env.Type, len(trimmed))
		if err != nil {
			return trimmed, true
		}
		return stub, true
	}
}

func compactPiToolStart(env piCompactEnvelope, fallback []byte) []byte {
	b, err := json.Marshal(struct {
		Type       string          `json:"type"`
		ToolCallID string          `json:"toolCallId,omitempty"`
		ToolName   string          `json:"toolName,omitempty"`
		Args       json.RawMessage `json:"args,omitempty"`
	}{
		Type:       env.Type,
		ToolCallID: env.ToolCallID,
		ToolName:   env.ToolName,
		Args:       compactRawJSONValue(env.Args, maxCompactToolArgsBytes),
	})
	if err != nil {
		return fallback
	}
	return b
}

func compactPiToolEnd(env piCompactEnvelope, fallback []byte) []byte {
	b, err := json.Marshal(struct {
		Type       string          `json:"type"`
		ToolCallID string          `json:"toolCallId,omitempty"`
		ToolName   string          `json:"toolName,omitempty"`
		IsError    bool            `json:"isError,omitempty"`
		Result     json.RawMessage `json:"result,omitempty"`
	}{
		Type:       env.Type,
		ToolCallID: env.ToolCallID,
		ToolName:   env.ToolName,
		IsError:    env.IsError,
		Result:     compactRawJSONValue(env.Result, maxCompactToolResultBytes),
	})
	if err != nil {
		return fallback
	}
	return b
}

func compactPiMessageEnd(env piCompactEnvelope, fallback []byte) ([]byte, bool) {
	compactedMsg, ok := compactPiAssistantMessage(env.Message)
	if !ok {
		//Why: Drop user prompt echoes and full-file toolResult message_end copies;
		// ParsePiJSONL only reads assistant messages and tool_execution_end already
		// records bounded tool outcomes.
		return nil, false
	}
	b, err := json.Marshal(struct {
		Type    string          `json:"type"`
		Message json.RawMessage `json:"message"`
	}{
		Type:    env.Type,
		Message: compactedMsg,
	})
	if err != nil {
		return fallback, true
	}
	return b, true
}

func compactPiTurnEnd(env piCompactEnvelope, fallback []byte) ([]byte, bool) {
	compactedMsg, ok := compactPiAssistantMessage(env.Message)
	if !ok {
		return nil, false
	}
	b, err := json.Marshal(struct {
		Type             string          `json:"type"`
		Message          json.RawMessage `json:"message"`
		ToolResultsCount int             `json:"toolResultsCount,omitempty"`
	}{
		Type:             env.Type,
		Message:          compactedMsg,
		ToolResultsCount: len(env.ToolResults),
	})
	if err != nil {
		return fallback, true
	}
	return b, true
}

func compactPiAgentEnd(env piCompactEnvelope, fallback []byte) []byte {
	//Why: pi's agent_end re-serializes the entire conversation history (often >600 KB).
	// ParsePiJSONL scans backwards solely for the last assistant message, so keeping
	// only that compacted assistant message preserves 100% parser parity at <1% size.
	kept := []json.RawMessage{}
	for i := len(env.Messages) - 1; i >= 0; i-- {
		if compactedMsg, ok := compactPiAssistantMessage(env.Messages[i]); ok {
			kept = []json.RawMessage{compactedMsg}
			break
		}
	}
	b, err := json.Marshal(struct {
		Type                 string            `json:"type"`
		Messages             []json.RawMessage `json:"messages"`
		Compacted            bool              `json:"compacted"`
		OriginalMessageCount int               `json:"original_message_count"`
	}{
		Type:                 env.Type,
		Messages:             kept,
		Compacted:            true,
		OriginalMessageCount: len(env.Messages),
	})
	if err != nil {
		return fallback
	}
	return b
}

func compactPiAssistantMessage(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false
	}
	var msg struct {
		Role         string          `json:"role"`
		Content      json.RawMessage `json:"content"`
		StopReason   string          `json:"stopReason,omitempty"`
		ErrorMessage string          `json:"errorMessage,omitempty"`
		Usage        json.RawMessage `json:"usage,omitempty"`
	}
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		return nil, false
	}
	if !strings.EqualFold(strings.TrimSpace(msg.Role), "assistant") {
		return nil, false
	}
	msg.Content = compactAssistantContent(msg.Content)
	if len(bytes.TrimSpace(msg.Usage)) > maxCompactUsageBytes {
		msg.Usage = nil
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return trimmed, true
	}
	return b, true
}

func compactAssistantContent(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return raw
	}
	var rawBlocks []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawBlocks); err != nil {
		return raw
	}
	out := make([]json.RawMessage, 0, len(rawBlocks))
	for _, rb := range rawBlocks {
		var hdr struct {
			Type      string          `json:"type"`
			Thinking  string          `json:"thinking,omitempty"`
			ID        string          `json:"id,omitempty"`
			Name      string          `json:"name,omitempty"`
			Arguments json.RawMessage `json:"arguments,omitempty"`
		}
		if err := json.Unmarshal(rb, &hdr); err != nil {
			out = append(out, compactRawJSONValue(rb, maxCompactOtherBlockBytes))
			continue
		}
		switch hdr.Type {
		case "text":
			//Why: Never truncate assistant text blocks; they carry the final review
			// Verdict, Findings, and Summary consumed by ParsePiJSONL and ParseReviewVerdict.
			out = append(out, bytes.TrimSpace(rb))
		case "thinking":
			//Why: Strip verbose thinking signatures and bound thinking text to 512 B
			// so multi-KB chain-of-thought dumps do not bloat persisted review logs.
			truncated := len(hdr.Thinking) > maxCompactThinkingBytes
			stub := struct {
				Type          string `json:"type"`
				Thinking      string `json:"thinking,omitempty"`
				Truncated     bool   `json:"truncated,omitempty"`
				OriginalBytes int    `json:"original_bytes,omitempty"`
			}{
				Type:      "thinking",
				Thinking:  truncateUTF8String(hdr.Thinking, maxCompactThinkingBytes),
				Truncated: truncated,
			}
			if truncated {
				stub.OriginalBytes = len(hdr.Thinking)
			}
			if b, err := json.Marshal(stub); err == nil {
				out = append(out, b)
			}
		case "toolCall":
			stub := struct {
				Type      string          `json:"type"`
				ID        string          `json:"id,omitempty"`
				Name      string          `json:"name,omitempty"`
				Arguments json.RawMessage `json:"arguments,omitempty"`
			}{
				Type:      "toolCall",
				ID:        hdr.ID,
				Name:      hdr.Name,
				Arguments: compactRawJSONValue(hdr.Arguments, maxCompactToolArgsBytes),
			}
			if b, err := json.Marshal(stub); err == nil {
				out = append(out, b)
			}
		default:
			out = append(out, compactRawJSONValue(rb, maxCompactOtherBlockBytes))
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return raw
	}
	return b
}

func compactRawJSONValue(raw json.RawMessage, maxBytes int) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if maxBytes <= 0 || len(trimmed) <= maxBytes {
		return trimmed
	}
	stub := struct {
		Compacted     bool   `json:"compacted"`
		Truncated     bool   `json:"truncated"`
		OriginalBytes int    `json:"original_bytes"`
		Preview       string `json:"preview"`
	}{
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: len(trimmed),
		Preview:       truncateUTF8String(string(trimmed), maxBytes),
	}
	b, err := json.Marshal(stub)
	if err != nil {
		return nil
	}
	return b
}

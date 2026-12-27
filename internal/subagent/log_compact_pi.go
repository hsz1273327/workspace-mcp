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
	Type         string            `json:"type"`
	ID           string            `json:"id"`
	Error        string            `json:"error"`
	ErrorMessage string            `json:"errorMessage"`
	ToolCallID   string            `json:"toolCallId"`
	ToolName     string            `json:"toolName"`
	Args         json.RawMessage   `json:"args"`
	Result       json.RawMessage   `json:"result"`
	IsError      bool              `json:"isError"`
	Message      json.RawMessage   `json:"message"`
	Messages     []json.RawMessage `json:"messages"`
	ToolResults  jsonArrayCount    `json:"toolResults"`
}

// jsonArrayCount counts top-level elements of a JSON array with zero heap allocations.
// Why: turn_end.toolResults can carry multi-MiB tool outputs that are never emitted;
// scanning raw validated JSON bytes directly avoids Decoder.Token string allocations.
type jsonArrayCount int

func (c *jsonArrayCount) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < 2 || trimmed[0] != '[' {
		*c = 0
		return nil
	}
	n := 0
	depth := 0
	inElem := false
	for i := 1; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch == '"' {
			if depth == 0 {
				inElem = true
			}
			end := scanJSONStringEnd(trimmed, i)
			if end < 0 {
				break
			}
			i = end
			continue
		}
		if depth == 0 {
			switch ch {
			case ' ', '\t', '\r', '\n':
				continue
			case ']':
				if inElem {
					n++
				}
				*c = jsonArrayCount(n)
				return nil
			case ',':
				if inElem {
					n++
					inElem = false
				}
			case '{', '[':
				inElem = true
				depth++
			default:
				inElem = true
			}
			continue
		}
		switch ch {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
	}
	*c = jsonArrayCount(n)
	return nil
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
	case "session":
		return compactPiSession(env, trimmed), true
	case "error":
		return compactPiError(env, trimmed), true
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

func compactPiSession(env piCompactEnvelope, trimmed []byte) []byte {
	if len(trimmed) <= maxCompactUnknownEventBytes {
		return trimmed
	}
	b, err := marshalCompactJSON(struct {
		Type          string `json:"type"`
		ID            string `json:"id,omitempty"`
		Compacted     bool   `json:"compacted"`
		Truncated     bool   `json:"truncated"`
		OriginalBytes int    `json:"original_bytes"`
	}{
		Type:          "session",
		ID:            truncateUTF8String(strings.TrimSpace(env.ID), maxCompactUnknownEventBytes),
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: len(trimmed),
	})
	if err != nil {
		return trimmed
	}
	return b
}

func compactPiError(env piCompactEnvelope, trimmed []byte) []byte {
	if len(trimmed) <= maxCompactErrorBytes {
		return trimmed
	}
	//Why: Enforce one combined encoded-byte budget so the entire compacted error
	// JSON line never exceeds maxCompactErrorBytes (64 KiB), even when both
	// errorMessage and error are populated with escape-heavy content.
	const envelopeOverhead = 256
	budget := maxCompactErrorBytes - envelopeOverhead
	errMsg := strings.TrimSpace(env.ErrorMessage)
	errStr := strings.TrimSpace(env.Error)
	var rawMsg, rawErr json.RawMessage
	switch {
	case errMsg != "" && errStr != "":
		rawMsg = marshalBoundedJSONString(errMsg, budget/2)
		rem := budget - len(rawMsg)
		if rem > 0 {
			rawErr = marshalBoundedJSONString(errStr, rem)
		}
	case errMsg != "":
		rawMsg = marshalBoundedJSONString(errMsg, budget)
	case errStr != "":
		rawErr = marshalBoundedJSONString(errStr, budget)
	}
	b, err := marshalCompactJSON(struct {
		Type          string          `json:"type"`
		ErrorMessage  json.RawMessage `json:"errorMessage,omitempty"`
		Error         json.RawMessage `json:"error,omitempty"`
		Compacted     bool            `json:"compacted"`
		Truncated     bool            `json:"truncated"`
		OriginalBytes int             `json:"original_bytes"`
	}{
		Type:          "error",
		ErrorMessage:  rawMsg,
		Error:         rawErr,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: len(trimmed),
	})
	if err != nil {
		return trimmed
	}
	return b
}

func compactPiToolStart(env piCompactEnvelope, fallback []byte) []byte {
	b, err := marshalCompactJSON(struct {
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
	b, err := marshalCompactJSON(struct {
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
	b, err := marshalCompactJSON(struct {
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
	b, err := marshalCompactJSON(struct {
		Type             string          `json:"type"`
		Message          json.RawMessage `json:"message"`
		ToolResultsCount int             `json:"toolResultsCount,omitempty"`
	}{
		Type:             env.Type,
		Message:          compactedMsg,
		ToolResultsCount: int(env.ToolResults),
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
	b, err := marshalCompactJSON(struct {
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
	content := compactAssistantContent(msg.Content)
	usage := msg.Usage
	if len(bytes.TrimSpace(usage)) > maxCompactUsageBytes {
		usage = nil
	}
	//Why: Bound errorMessage by its JSON-encoded length (<=64 KiB) so total
	// assistant message size (512 KiB text + 128 KiB non-text + 64 KiB error)
	// always stays strictly below maxCompactedOutputLineBytes (1 MiB).
	var rawErrMsg json.RawMessage
	errTruncated := false
	errOrigBytes := 0
	if msg.ErrorMessage != "" {
		if encoded, err := marshalCompactJSON(msg.ErrorMessage); err == nil && len(encoded) <= maxCompactErrorBytes {
			rawErrMsg = encoded
		} else {
			rawErrMsg = marshalBoundedJSONString(msg.ErrorMessage, maxCompactErrorBytes)
			errTruncated = true
			errOrigBytes = len(msg.ErrorMessage)
		}
	}
	b, err := marshalCompactJSON(struct {
		Role          string          `json:"role"`
		Content       json.RawMessage `json:"content"`
		StopReason    string          `json:"stopReason,omitempty"`
		ErrorMessage  json.RawMessage `json:"errorMessage,omitempty"`
		Truncated     bool            `json:"truncated,omitempty"`
		OriginalBytes int             `json:"original_bytes,omitempty"`
		Usage         json.RawMessage `json:"usage,omitempty"`
	}{
		Role:          msg.Role,
		Content:       content,
		StopReason:    msg.StopReason,
		ErrorMessage:  rawErrMsg,
		Truncated:     errTruncated,
		OriginalBytes: errOrigBytes,
		Usage:         usage,
	})
	if err != nil {
		return trimmed, true
	}
	return b, true
}

func compactAssistantContent(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return marshalBoundedJSONString(s, maxCompactAssistantTextBytes)
		}
		return trimmed
	}
	if trimmed[0] != '[' {
		return raw
	}
	var rawBlocks []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawBlocks); err != nil {
		return raw
	}
	out := make([]json.RawMessage, 0, len(rawBlocks))
	//Why: Enforce separate encoded-byte budgets for text (512 KiB) and non-text
	// blocks (128 KiB) so escape-heavy text or hundreds of toolCall blocks can
	// never push the compacted event over the 1 MiB ceiling and lose FinalText/StopReason.
	remainingTextEncoded := maxCompactAssistantTextBytes
	remainingNonTextEncoded := maxCompactNonTextBlocksBytes
	for _, rb := range rawBlocks {
		var hdr struct {
			Type      string          `json:"type"`
			Text      string          `json:"text,omitempty"`
			Thinking  string          `json:"thinking,omitempty"`
			ID        string          `json:"id,omitempty"`
			Name      string          `json:"name,omitempty"`
			Arguments json.RawMessage `json:"arguments,omitempty"`
		}
		if err := json.Unmarshal(rb, &hdr); err != nil {
			compacted := compactRawJSONValue(rb, maxCompactOtherBlockBytes)
			if len(compacted)+1 <= remainingNonTextEncoded {
				remainingNonTextEncoded -= len(compacted) + 1
				out = append(out, compacted)
			}
			continue
		}
		switch hdr.Type {
		case "text":
			if remainingTextEncoded <= 64 {
				continue
			}
			// Rebuild the text block with only type/text (dropping unknown fields)
			// and bound its encoded JSON length to remainingTextEncoded.
			b := marshalBoundedTextBlock(hdr.Text, remainingTextEncoded)
			if len(b) > 0 {
				remainingTextEncoded -= len(b) + 1
				out = append(out, b)
			}
		case "thinking":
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
			if b, err := marshalCompactJSON(stub); err == nil && len(b)+1 <= remainingNonTextEncoded {
				remainingNonTextEncoded -= len(b) + 1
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
			if b, err := marshalCompactJSON(stub); err == nil && len(b)+1 <= remainingNonTextEncoded {
				remainingNonTextEncoded -= len(b) + 1
				out = append(out, b)
			}
		default:
			compacted := compactRawJSONValue(rb, maxCompactOtherBlockBytes)
			if len(compacted)+1 <= remainingNonTextEncoded {
				remainingNonTextEncoded -= len(compacted) + 1
				out = append(out, compacted)
			}
		}
	}
	b, err := marshalCompactJSON(out)
	if err != nil {
		return raw
	}
	return b
}

func marshalBoundedJSONString(s string, maxEncodedBytes int) json.RawMessage {
	if b, err := marshalCompactJSON(s); err == nil && len(b) <= maxEncodedBytes {
		return b
	}
	lo, hi := 0, len(s)
	best := json.RawMessage(`""`)
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := truncateUTF8String(s, mid)
		b, err := marshalCompactJSON(cand)
		if err == nil && len(b) <= maxEncodedBytes {
			best = b
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

func marshalBoundedTextBlock(text string, maxEncodedBytes int) json.RawMessage {
	if b, err := marshalCompactJSON(struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{Type: "text", Text: text}); err == nil && len(b) <= maxEncodedBytes {
		return b
	}
	lo, hi := 0, len(text)
	var best json.RawMessage
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := truncateUTF8String(text, mid)
		b, err := marshalCompactJSON(struct {
			Type          string `json:"type"`
			Text          string `json:"text"`
			Truncated     bool   `json:"truncated"`
			OriginalBytes int    `json:"original_bytes"`
		}{
			Type:          "text",
			Text:          cand,
			Truncated:     true,
			OriginalBytes: len(text),
		})
		if err == nil && len(b) <= maxEncodedBytes {
			best = b
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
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
		//Why: Slice trimmed before converting to string so multi-MiB tool payloads
		// do not allocate a full-size string copy just to emit a 2 KiB preview.
		Preview: compactTruncateUTF8Bytes(trimmed, maxBytes),
	}
	b, err := marshalCompactJSON(stub)
	if err != nil {
		return nil
	}
	return b
}

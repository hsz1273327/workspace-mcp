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
	Type         string          `json:"type"`
	ID           string          `json:"id"`
	Error        string          `json:"error"`
	ErrorMessage string          `json:"errorMessage"`
	ToolCallID   string          `json:"toolCallId"`
	ToolName     string          `json:"toolName"`
	Args         json.RawMessage `json:"args"`
	Result       json.RawMessage `json:"result"`
	IsError      bool            `json:"isError"`
	Message      json.RawMessage `json:"message"`
	//Why: Keep messages as raw JSON bytes so null-heavy or large arrays never
	// amplify into []json.RawMessage allocations during envelope unmarshal.
	Messages    json.RawMessage `json:"messages"`
	ToolResults jsonArrayCount  `json:"toolResults"`
}

// jsonArrayCount counts top-level elements of a JSON array with zero heap allocations.
// Why: turn_end.toolResults can carry multi-MiB tool outputs that are never emitted;
// scanning raw validated JSON bytes directly avoids Decoder.Token string allocations.
type jsonArrayCount int

func (c *jsonArrayCount) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	n := scanJSONArrayElements(trimmed, nil)
	if n < 0 {
		*c = 0
		return nil
	}
	*c = jsonArrayCount(n)
	return nil
}

// scanJSONArrayElements walks top-level elements of a validated JSON array with
// zero heap allocations, invoking fn (when non-nil) with each trimmed element slice.
func scanJSONArrayElements(trimmed []byte, fn func(elem []byte)) int {
	if len(trimmed) < 2 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return -1
	}
	n, depth, elemStart := 0, 0, -1
	for i := 1; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch == '"' {
			if depth == 0 && elemStart < 0 {
				elemStart = i
			}
			end := scanJSONStringEnd(trimmed, i)
			if end < 0 {
				return -1
			}
			i = end
			continue
		}
		if depth == 0 {
			switch ch {
			case ' ', '\t', '\r', '\n':
				continue
			case ']':
				if elemStart >= 0 {
					if fn != nil {
						fn(bytes.TrimSpace(trimmed[elemStart:i]))
					}
					n++
				}
				return n
			case ',':
				if elemStart >= 0 {
					if fn != nil {
						fn(bytes.TrimSpace(trimmed[elemStart:i]))
					}
					n++
					elemStart = -1
				}
			case '{', '[':
				if elemStart < 0 {
					elemStart = i
				}
				depth++
			default:
				if elemStart < 0 {
					elemStart = i
				}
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
	return -1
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
	//Why: Short-circuit droppable streaming events before full json.Unmarshal only
	// when the complete line is valid JSON, so an incomplete message_update fragment
	// interleaved with non-JSON stderr diagnostics is preserved verbatim instead of dropped.
	if isDroppablePiEventType(probeJSONEventType(trimmed)) && json.Valid(trimmed) {
		return nil, false
	}

	var env piCompactEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return line, true
	}
	if strings.TrimSpace(env.Type) == "" {
		if len(trimmed) <= maxCompactUnknownEventBytes {
			return trimmed, true
		}
		//Why: Pass empty type so the stub omits "type" and preserves ParsePiJSONL
		// raw-fallback parity (EventCount == 0) for oversized untyped JSON lines.
		if stub, err := marshalCompactedStub("", len(trimmed)); err == nil {
			return stub, true
		}
		return trimmed, true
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
		Type          string          `json:"type"`
		ID            json.RawMessage `json:"id,omitempty"`
		Compacted     bool            `json:"compacted"`
		Truncated     bool            `json:"truncated"`
		OriginalBytes int             `json:"original_bytes"`
	}{
		Type:          "session",
		ID:            boundMetaJSONString(strings.TrimSpace(env.ID)),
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

func boundMetaJSONString(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return marshalBoundedJSONString(s, maxCompactMetaStringBytes)
}

func compactPiToolStart(env piCompactEnvelope, fallback []byte) []byte {
	b, err := marshalCompactJSON(struct {
		Type       string          `json:"type"`
		ToolCallID json.RawMessage `json:"toolCallId,omitempty"`
		ToolName   json.RawMessage `json:"toolName,omitempty"`
		Args       json.RawMessage `json:"args,omitempty"`
	}{
		Type:       env.Type,
		ToolCallID: boundMetaJSONString(env.ToolCallID),
		ToolName:   boundMetaJSONString(env.ToolName),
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
		ToolCallID json.RawMessage `json:"toolCallId,omitempty"`
		ToolName   json.RawMessage `json:"toolName,omitempty"`
		IsError    bool            `json:"isError,omitempty"`
		Result     json.RawMessage `json:"result,omitempty"`
	}{
		Type:       env.Type,
		ToolCallID: boundMetaJSONString(env.ToolCallID),
		ToolName:   boundMetaJSONString(env.ToolName),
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

func containsASCIIFold(b []byte, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 || len(b) < n {
		return false
	}
	for i := 0; i <= len(b)-n; i++ {
		match := true
		for j := 0; j < n; j++ {
			c := b[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func compactPiAgentEnd(env piCompactEnvelope, fallback []byte) []byte {
	//Why: pi's agent_end re-serializes the entire conversation history (often >600 KB).
	// ParsePiJSONL scans backwards solely for the last assistant message, so keeping
	// only that compacted assistant message preserves 100% parser parity at <1% size.
	// Scan env.Messages zero-copy so sparse/null-heavy arrays never allocate []json.RawMessage.
	var lastAssistantRaw []byte
	origCount := scanJSONArrayElements(bytes.TrimSpace(env.Messages), func(elem []byte) {
		if len(elem) == 0 || elem[0] != '{' {
			return
		}
		if !containsASCIIFold(elem, "assistant") && !bytes.Contains(elem, []byte(`\u`)) {
			return
		}
		//Why: Match compactPiAssistantMessage/piMessage field types during candidate
		// selection so a malformed trailing assistant entry (e.g. non-string stopReason)
		// falls back to the preceding valid assistant message, preserving ParsePiJSONL parity.
		var hdr struct {
			Role         string          `json:"role"`
			Content      json.RawMessage `json:"content"`
			StopReason   string          `json:"stopReason,omitempty"`
			ErrorMessage string          `json:"errorMessage,omitempty"`
			Usage        json.RawMessage `json:"usage,omitempty"`
		}
		if json.Unmarshal(elem, &hdr) == nil && strings.EqualFold(strings.TrimSpace(hdr.Role), "assistant") {
			lastAssistantRaw = elem
		}
	})
	if origCount < 0 {
		origCount = 0
	}
	kept := []json.RawMessage{}
	if len(lastAssistantRaw) > 0 {
		if compactedMsg, ok := compactPiAssistantMessage(lastAssistantRaw); ok {
			kept = []json.RawMessage{compactedMsg}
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
		OriginalMessageCount: origCount,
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
		//Why: Skip eager full encode when len(msg.ErrorMessage) already exceeds the
		// budget to avoid allocating a duplicate multi-MiB buffer before truncation.
		if len(msg.ErrorMessage)+2 <= maxCompactErrorBytes {
			if encoded, err := marshalCompactJSON(msg.ErrorMessage); err == nil && len(encoded) <= maxCompactErrorBytes {
				rawErrMsg = encoded
			}
		}
		if rawErrMsg == nil {
			rawErrMsg = marshalBoundedJSONString(msg.ErrorMessage, maxCompactErrorBytes)
			errTruncated = true
			errOrigBytes = len(msg.ErrorMessage)
		}
	}
	b, err := marshalCompactJSON(struct {
		Role          string          `json:"role"`
		Content       json.RawMessage `json:"content"`
		StopReason    json.RawMessage `json:"stopReason,omitempty"`
		ErrorMessage  json.RawMessage `json:"errorMessage,omitempty"`
		Truncated     bool            `json:"truncated,omitempty"`
		OriginalBytes int             `json:"original_bytes,omitempty"`
		Usage         json.RawMessage `json:"usage,omitempty"`
	}{
		Role:          "assistant",
		Content:       content,
		StopReason:    boundMetaJSONString(strings.TrimSpace(msg.StopReason)),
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

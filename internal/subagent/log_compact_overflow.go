package subagent

import (
	"bytes"
	"encoding/json"
	"strings"
)

func marshalCompactedStub(evType string, origBytes int) ([]byte, error) {
	return marshalCompactJSON(struct {
		Type          string `json:"type"`
		Compacted     bool   `json:"compacted"`
		Truncated     bool   `json:"truncated"`
		OriginalBytes int    `json:"original_bytes"`
	}{
		Type:          evType,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
}

// recoverOverflowPiEvent structurally salvages top-level parser-visible fields
// when a single JSONL line exceeds maxLineBytes (4 MiB).
// Why: Every path uses strict top-level JSON structure (depth-1 head decoding
// for message_end/turn_end/error/tool_execution_start/session, or exact final
// array-element extraction from the closing `]}` of agent_end) and NEVER scans
// arbitrary nested keys in toolCall.arguments or toolResults, eliminating any
// possibility of fabricating FinalText or StopReason from untrusted tool data.
func recoverOverflowPiEvent(evType string, head, tail []byte, origBytes int) ([]byte, bool) {
	switch evType {
	case "message_end", "turn_end":
		return recoverOverflowHeadMessageEvent(evType, head, origBytes)
	case "agent_end":
		return recoverOverflowAgentEndEvent(tail, origBytes)
	case "error":
		return recoverOverflowErrorEvent(head, origBytes)
	case "tool_execution_start":
		return recoverOverflowToolStartEvent(head, origBytes)
	case "tool_execution_end":
		return recoverOverflowToolEndEvent(head, origBytes)
	case "session":
		return recoverOverflowSessionEvent(head, origBytes)
	default:
		return nil, false
	}
}

// recoverOverflowHeadMessageEvent decodes the top-level `"message"` JSON object
// from the bounded 64 KiB head window of an overflowed message_end or turn_end
// event (e.g. a turn_end whose assistant message is small while trailing
// toolResults exceed 4 MiB).
func recoverOverflowHeadMessageEvent(evType string, head []byte, origBytes int) ([]byte, bool) {
	rawMsg, ok := decodeTopLevelJSONFieldRaw(head, "message")
	if !ok {
		return nil, false
	}
	compactedMsg, ok := compactPiAssistantMessage(rawMsg)
	if !ok {
		return nil, false
	}
	b, err := marshalCompactJSON(struct {
		Type          string          `json:"type"`
		Message       json.RawMessage `json:"message"`
		Compacted     bool            `json:"compacted"`
		Truncated     bool            `json:"truncated"`
		OriginalBytes int             `json:"original_bytes"`
	}{
		Type:          evType,
		Message:       compactedMsg,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
	return b, err == nil
}

// recoverOverflowAgentEndEvent walks backwards across complete top-level array
// elements preceding the closing `]}` of an overflowed agent_end line inside
// the bounded 256 KiB tail window, returning the last assistant message (skipping
// trailing toolResult/user entries just like compactPiAgentEnd and ParsePiJSONL).
func recoverOverflowAgentEndEvent(tail []byte, origBytes int) ([]byte, bool) {
	trimmed := bytes.TrimRight(tail, " \t\r\n")
	if len(trimmed) < 4 || trimmed[len(trimmed)-1] != '}' {
		return nil, false
	}
	inner := bytes.TrimRight(trimmed[:len(trimmed)-1], " \t\r\n")
	if len(inner) < 2 || inner[len(inner)-1] != ']' {
		return nil, false
	}
	cursor := bytes.TrimRight(inner[:len(inner)-1], " \t\r\n")
	for len(cursor) >= 2 {
		rawElem, nextCursor, ok := popTrailingArrayObjectElement(cursor)
		if !ok {
			return nil, false
		}
		if compactedMsg, ok := compactPiAssistantMessage(rawElem); ok {
			b, err := marshalCompactJSON(struct {
				Type          string            `json:"type"`
				Messages      []json.RawMessage `json:"messages"`
				Compacted     bool              `json:"compacted"`
				Truncated     bool              `json:"truncated"`
				OriginalBytes int               `json:"original_bytes"`
			}{
				Type:          "agent_end",
				Messages:      []json.RawMessage{compactedMsg},
				Compacted:     true,
				Truncated:     true,
				OriginalBytes: origBytes,
			})
			return b, err == nil
		}
		cursor = nextCursor
	}
	return nil, false
}

// popTrailingArrayObjectElement matches the final `{...}` element at the end of
// cursor using string-aware reverse brace depth, validates it with encoding/json,
// and returns the preceding slice before ',' (or empty slice at '[').
func popTrailingArrayObjectElement(cursor []byte) (json.RawMessage, []byte, bool) {
	elemEnd := bytes.TrimRight(cursor, " \t\r\n")
	if len(elemEnd) < 2 || elemEnd[len(elemEnd)-1] != '}' {
		return nil, nil, false
	}
	depth := 0
	inStr := false
	start := -1
	for i := len(elemEnd) - 1; i >= 0; i-- {
		ch := elemEnd[i]
		if ch == '"' && !isEscapedQuote(elemEnd, i) {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		switch ch {
		case '}', ']':
			depth++
		case '{':
			depth--
			if depth == 0 {
				start = i
			}
		case '[':
			depth--
			if depth <= 0 {
				return nil, nil, false
			}
		}
		if start >= 0 {
			break
		}
	}
	if start < 0 {
		return nil, nil, false
	}
	before := bytes.TrimRight(elemEnd[:start], " \t\r\n")
	var nextCursor []byte
	if len(before) > 0 {
		prev := before[len(before)-1]
		if prev == ',' {
			nextCursor = bytes.TrimRight(before[:len(before)-1], " \t\r\n")
		} else if prev != '[' {
			return nil, nil, false
		}
	}
	rawObj, _, ok := decodeSingleJSONObject(elemEnd[start:])
	if !ok {
		return nil, nil, false
	}
	return rawObj, nextCursor, true
}

func recoverOverflowToolEndEvent(head []byte, origBytes int) ([]byte, bool) {
	toolName := probeTopLevelJSONStringField(head, "toolName")
	toolCallID := probeTopLevelJSONStringField(head, "toolCallId")
	if toolName == "" && toolCallID == "" {
		return nil, false
	}
	var isError bool
	if rawErr, ok := decodeTopLevelJSONFieldRaw(head, "isError"); ok {
		_ = json.Unmarshal(rawErr, &isError)
	}
	var resultPreview json.RawMessage
	if rawRes, ok := decodeTopLevelJSONFieldRaw(head, "result"); ok {
		resultPreview = compactRawJSONValue(rawRes, maxCompactToolResultBytes)
	} else if preview := extractTopLevelFieldPreview(head, "result", maxCompactToolResultBytes); preview != "" {
		if b, err := marshalCompactJSON(struct {
			Compacted     bool   `json:"compacted"`
			Truncated     bool   `json:"truncated"`
			OriginalBytes int    `json:"original_bytes"`
			Preview       string `json:"preview"`
		}{
			Compacted:     true,
			Truncated:     true,
			OriginalBytes: origBytes,
			Preview:       preview,
		}); err == nil {
			resultPreview = b
		}
	}
	b, err := marshalCompactJSON(struct {
		Type          string          `json:"type"`
		ToolCallID    string          `json:"toolCallId,omitempty"`
		ToolName      string          `json:"toolName,omitempty"`
		IsError       bool            `json:"isError,omitempty"`
		Result        json.RawMessage `json:"result,omitempty"`
		Compacted     bool            `json:"compacted"`
		Truncated     bool            `json:"truncated"`
		OriginalBytes int             `json:"original_bytes"`
	}{
		Type:          "tool_execution_end",
		ToolCallID:    toolCallID,
		ToolName:      toolName,
		IsError:       isError,
		Result:        resultPreview,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
	return b, err == nil
}

func extractTopLevelFieldPreview(prefix []byte, key string, maxBytes int) string {
	trimmed := bytes.TrimLeft(prefix, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	quotedKey := []byte(`"` + key + `"`)
	depth := 0
	for i := 0; i < len(trimmed); i++ {
		switch trimmed[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case '"':
			end := scanJSONStringEnd(trimmed, i)
			if end < 0 {
				return ""
			}
			if depth == 1 && bytes.Equal(trimmed[i:end+1], quotedKey) {
				rest := bytes.TrimLeft(trimmed[end+1:], " \t\r\n")
				if len(rest) > 0 && rest[0] == ':' {
					val := bytes.TrimLeft(rest[1:], " \t\r\n")
					return compactTruncateUTF8Bytes(val, maxBytes)
				}
			}
			i = end
		}
	}
	return ""
}

func recoverOverflowErrorEvent(head []byte, origBytes int) ([]byte, bool) {
	errMsg := probeTopLevelJSONStringField(head, "errorMessage")
	errField := probeTopLevelJSONStringField(head, "error")
	if errMsg == "" && errField == "" {
		return nil, false
	}
	b, err := marshalCompactJSON(struct {
		Type          string `json:"type"`
		ErrorMessage  string `json:"errorMessage,omitempty"`
		Error         string `json:"error,omitempty"`
		Compacted     bool   `json:"compacted"`
		Truncated     bool   `json:"truncated"`
		OriginalBytes int    `json:"original_bytes"`
	}{
		Type:          "error",
		ErrorMessage:  truncateUTF8String(errMsg, maxCompactUnknownEventBytes),
		Error:         truncateUTF8String(errField, maxCompactUnknownEventBytes),
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
	return b, err == nil
}

func recoverOverflowToolStartEvent(head []byte, origBytes int) ([]byte, bool) {
	toolName := probeTopLevelJSONStringField(head, "toolName")
	toolCallID := probeTopLevelJSONStringField(head, "toolCallId")
	if toolName == "" {
		return nil, false
	}
	b, err := marshalCompactJSON(struct {
		Type          string `json:"type"`
		ToolCallID    string `json:"toolCallId,omitempty"`
		ToolName      string `json:"toolName"`
		Compacted     bool   `json:"compacted"`
		Truncated     bool   `json:"truncated"`
		OriginalBytes int    `json:"original_bytes"`
	}{
		Type:          "tool_execution_start",
		ToolCallID:    toolCallID,
		ToolName:      toolName,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
	return b, err == nil
}

func recoverOverflowSessionEvent(head []byte, origBytes int) ([]byte, bool) {
	id := probeTopLevelJSONStringField(head, "id")
	if id == "" {
		return nil, false
	}
	b, err := marshalCompactJSON(struct {
		Type          string `json:"type"`
		ID            string `json:"id"`
		Compacted     bool   `json:"compacted"`
		Truncated     bool   `json:"truncated"`
		OriginalBytes int    `json:"original_bytes"`
	}{
		Type:          "session",
		ID:            id,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
	return b, err == nil
}

// probeJSONEventType extracts the top-level `"type"` string field from a bounded
// JSON object prefix while respecting brace depth and string literals.
func probeJSONEventType(prefix []byte) string {
	if len(prefix) > overflowTypeProbeBytes {
		prefix = prefix[:overflowTypeProbeBytes]
	}
	return probeTopLevelJSONStringField(prefix, "type")
}

// probeTopLevelJSONStringField scans a bounded JSON object prefix at brace depth 1
// and returns the decoded string value for the given top-level key.
func probeTopLevelJSONStringField(prefix []byte, key string) string {
	raw, ok := decodeTopLevelJSONFieldRaw(prefix, key)
	if !ok {
		return ""
	}
	var val string
	if err := json.Unmarshal(raw, &val); err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

// decodeTopLevelJSONFieldRaw scans a bounded JSON object prefix at brace depth 1
// for `"<key>": <value>` and decodes the complete JSON value using encoding/json.
func decodeTopLevelJSONFieldRaw(prefix []byte, key string) (json.RawMessage, bool) {
	trimmed := bytes.TrimLeft(prefix, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	quotedKey := []byte(`"` + key + `"`)
	depth := 0
	for i := 0; i < len(trimmed); i++ {
		switch trimmed[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case '"':
			end := scanJSONStringEnd(trimmed, i)
			if end < 0 {
				return nil, false
			}
			if depth == 1 && bytes.Equal(trimmed[i:end+1], quotedKey) {
				rest := bytes.TrimLeft(trimmed[end+1:], " \t\r\n")
				if len(rest) > 0 && rest[0] == ':' {
					rest = bytes.TrimLeft(rest[1:], " \t\r\n")
					if len(rest) == 0 {
						return nil, false
					}
					dec := json.NewDecoder(bytes.NewReader(rest))
					var val json.RawMessage
					if err := dec.Decode(&val); err == nil {
						return bytes.TrimSpace(val), true
					}
					return nil, false
				}
			}
			i = end
		}
	}
	return nil, false
}

func decodeSingleJSONObject(b []byte) (json.RawMessage, int, bool) {
	if len(b) == 0 || b[0] != '{' {
		return nil, 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, 0, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, 0, false
	}
	return trimmed, int(dec.InputOffset()), true
}

func isEscapedQuote(b []byte, idx int) bool {
	backslashes := 0
	for i := idx - 1; i >= 0 && b[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func scanJSONStringEnd(b []byte, start int) int {
	escaped := false
	for i := start + 1; i < len(b); i++ {
		if escaped {
			escaped = false
			continue
		}
		if b[i] == '\\' {
			escaped = true
			continue
		}
		if b[i] == '"' {
			return i
		}
	}
	return -1
}

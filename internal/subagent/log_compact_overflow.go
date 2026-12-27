package subagent

import (
	"bytes"
	"encoding/json"
	"strings"
)

func marshalCompactedStub(evType string, origBytes int) ([]byte, error) {
	return json.Marshal(struct {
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

func marshalCompactedStubWithPreview(evType string, origBytes int, tail []byte) ([]byte, error) {
	var preview string
	if len(tail) > 0 {
		start := 0
		if len(tail) > maxOverflowTailPreviewBytes {
			start = len(tail) - maxOverflowTailPreviewBytes
		}
		preview = strings.TrimSpace(compactTruncateUTF8Bytes(tail[start:], maxOverflowTailPreviewBytes))
	}
	return json.Marshal(struct {
		Type          string `json:"type"`
		Compacted     bool   `json:"compacted"`
		Truncated     bool   `json:"truncated"`
		OriginalBytes int    `json:"original_bytes"`
		TailPreview   string `json:"tail_preview,omitempty"`
	}{
		Type:          evType,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
		TailPreview:   preview,
	})
}

// recoverOverflowPiEvent structurally salvages parser-visible metadata from
// bounded head (4 KiB) and tail (256 KiB) windows when a single JSONL line
// exceeds maxLineBytes (4 MiB), maintaining parity with ParsePiJSONL,
// FormatSummary, ParseReviewVerdict, and watchBGTask's stopReason status check.
func recoverOverflowPiEvent(evType string, head, tail []byte, origBytes int) ([]byte, bool) {
	switch evType {
	case "agent_end", "message_end", "turn_end":
		return recoverOverflowAssistantEvent(evType, tail, origBytes)
	case "error":
		return recoverOverflowErrorEvent(head, tail, origBytes)
	case "tool_execution_start":
		return recoverOverflowToolStartEvent(head, tail, origBytes)
	case "session":
		return recoverOverflowSessionEvent(head, tail, origBytes)
	default:
		return nil, false
	}
}

func recoverOverflowAssistantEvent(evType string, tail []byte, origBytes int) ([]byte, bool) {
	if len(tail) == 0 {
		return nil, false
	}
	//Why: Prefer structural decoding of the actual last assistant message JSON
	// object via encoding/json + compactPiAssistantMessage so multiple text blocks,
	// string content, stopReason-only errors, and nested toolCall arguments with
	// "text"/"role" keys all match non-overflow compaction with 100% fidelity.
	compactedMsg, ok := decodeLastAssistantObject(tail)
	if !ok {
		compactedMsg, ok = recoverPartialTailAssistant(evType, tail)
	}
	if !ok {
		return nil, false
	}

	if evType == "agent_end" {
		b, err := json.Marshal(struct {
			Type          string            `json:"type"`
			Messages      []json.RawMessage `json:"messages"`
			Compacted     bool              `json:"compacted"`
			Truncated     bool              `json:"truncated"`
			OriginalBytes int               `json:"original_bytes"`
		}{
			Type:          evType,
			Messages:      []json.RawMessage{compactedMsg},
			Compacted:     true,
			Truncated:     true,
			OriginalBytes: origBytes,
		})
		return b, err == nil
	}

	b, err := json.Marshal(struct {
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

// decodeLastAssistantObject scans tail left-to-right for complete JSON objects
// whose top-level "role" is "assistant", skipping over nested objects (such as
// toolCall.arguments) once an outer assistant message object is decoded, and
// compacts the last valid assistant message via compactPiAssistantMessage.
func decodeLastAssistantObject(tail []byte) (json.RawMessage, bool) {
	roleKey := []byte(`"role"`)
	var lastCompacted json.RawMessage
	pos := 0
	for pos < len(tail) {
		rel := bytes.Index(tail[pos:], roleKey)
		if rel < 0 {
			break
		}
		roleIdx := pos + rel
		val, ok := decodeJSONStringAfterKey(tail[roleIdx+len(roleKey):])
		if !ok || !strings.EqualFold(strings.TrimSpace(val), "assistant") {
			pos = roleIdx + len(roleKey)
			continue
		}
		objStart := findEnclosingObjectStart(tail, roleIdx)
		if objStart < 0 {
			pos = roleIdx + len(roleKey)
			continue
		}
		rawObj, consumed, ok := decodeSingleJSONObject(tail[objStart:])
		if !ok {
			pos = roleIdx + len(roleKey)
			continue
		}
		if compacted, ok := compactPiAssistantMessage(rawObj); ok {
			lastCompacted = compacted
			// Advance past the entire decoded assistant object so nested
			// toolCall.arguments containing "role":"assistant" cannot override it.
			pos = objStart + consumed
			continue
		}
		pos = roleIdx + len(roleKey)
	}
	return lastCompacted, len(lastCompacted) > 0
}

// findEnclosingObjectStart walks backward from roleIdx to locate the opening '{'
// of the JSON object that directly owns the "role" key, while skipping string
// literals and balanced nested braces.
func findEnclosingObjectStart(b []byte, roleIdx int) int {
	depth := 0
	inStr := false
	for i := roleIdx - 1; i >= 0; i-- {
		ch := b[i]
		if ch == '"' && !isEscapedQuote(b, i) {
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
			if depth == 0 {
				return i
			}
			depth--
		case '[':
			if depth == 0 {
				return -1
			}
			depth--
		}
	}
	return -1
}

func isEscapedQuote(b []byte, idx int) bool {
	backslashes := 0
	for i := idx - 1; i >= 0 && b[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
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

// recoverPartialTailAssistant handles the rare case where the final assistant
// message itself exceeds the 256 KiB tail window so its opening '{' fell before
// the tail. It structurally decodes complete {"type":"text","text":"..."} blocks
// in order and recovers stopReason/errorMessage while excluding trailing
// toolResults or non-assistant roles.
func recoverPartialTailAssistant(evType string, tail []byte) (json.RawMessage, bool) {
	scope := tail
	if evType == "turn_end" {
		if trIdx := findJSONKeyColon(scope, `"toolResults"`); trIdx >= 0 {
			scope = scope[:trIdx]
		}
	}
	// If the tail ends inside a non-assistant role object (e.g. toolResult/user
	// message_end), do not synthesize an assistant message.
	if role, ok := findLastRoleValue(scope); ok && !strings.EqualFold(role, "assistant") {
		return nil, false
	}

	var texts []string
	totalText := 0
	pos := 0
	for pos < len(scope) {
		rel := bytes.IndexByte(scope[pos:], '{')
		if rel < 0 {
			break
		}
		start := pos + rel
		rawObj, consumed, ok := decodeSingleJSONObject(scope[start:])
		if !ok {
			pos = start + 1
			continue
		}
		var blk struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if err := json.Unmarshal(rawObj, &blk); err == nil && blk.Type == "text" {
			if t := strings.TrimSpace(blk.Text); t != "" {
				if totalText+len(t) > maxOverflowRecoveredTextBytes {
					rem := maxOverflowRecoveredTextBytes - totalText
					if rem > 0 {
						texts = append(texts, truncateUTF8String(t, rem))
						totalText = maxOverflowRecoveredTextBytes
					}
				} else {
					texts = append(texts, t)
					totalText += len(t)
				}
			}
			pos = start + consumed
			continue
		}
		pos = start + 1
	}

	errorMsg := extractLastJSONStringField(scope, "errorMessage")
	stopReason := extractLastJSONStringField(scope, "stopReason")
	if len(texts) == 0 && errorMsg == "" && stopReason == "" {
		return nil, false
	}

	type textBlock struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	var blocks []textBlock
	for _, t := range texts {
		blocks = append(blocks, textBlock{Type: "text", Text: t})
	}
	b, err := json.Marshal(struct {
		Role         string      `json:"role"`
		Content      []textBlock `json:"content,omitempty"`
		StopReason   string      `json:"stopReason,omitempty"`
		ErrorMessage string      `json:"errorMessage,omitempty"`
	}{
		Role:         "assistant",
		Content:      blocks,
		StopReason:   stopReason,
		ErrorMessage: errorMsg,
	})
	return b, err == nil
}

func recoverOverflowErrorEvent(head, tail []byte, origBytes int) ([]byte, bool) {
	errMsg := probeFieldFromHeadOrTail(head, tail, "errorMessage")
	errField := probeFieldFromHeadOrTail(head, tail, "error")
	if errMsg == "" && errField == "" {
		return nil, false
	}
	b, err := json.Marshal(struct {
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

func recoverOverflowToolStartEvent(head, tail []byte, origBytes int) ([]byte, bool) {
	toolName := probeFieldFromHeadOrTail(head, tail, "toolName")
	toolCallID := probeFieldFromHeadOrTail(head, tail, "toolCallId")
	if toolName == "" {
		return nil, false
	}
	b, err := json.Marshal(struct {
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

func recoverOverflowSessionEvent(head, tail []byte, origBytes int) ([]byte, bool) {
	id := probeFieldFromHeadOrTail(head, tail, "id")
	if id == "" {
		return nil, false
	}
	b, err := json.Marshal(struct {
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

func probeFieldFromHeadOrTail(head, tail []byte, field string) string {
	if v := probeTopLevelJSONStringField(head, field); v != "" {
		return v
	}
	return extractLastJSONStringField(tail, field)
}

func findLastRoleValue(b []byte) (string, bool) {
	roleKey := []byte(`"role"`)
	end := len(b)
	for end > 0 {
		idx := bytes.LastIndex(b[:end], roleKey)
		if idx < 0 {
			return "", false
		}
		if val, ok := decodeJSONStringAfterKey(b[idx+len(roleKey):]); ok {
			return strings.TrimSpace(val), true
		}
		end = idx
	}
	return "", false
}

func extractLastJSONStringField(tail []byte, key string) string {
	needle := []byte(`"` + key + `"`)
	end := len(tail)
	for end > 0 {
		idx := bytes.LastIndex(tail[:end], needle)
		if idx < 0 {
			return ""
		}
		if val, ok := decodeJSONStringAfterKey(tail[idx+len(needle):]); ok {
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				return trimmed
			}
		}
		end = idx
	}
	return ""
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
	quotedKey := []byte(`"` + key + `"`)
	depth := 0
	for i := 0; i < len(prefix); i++ {
		switch prefix[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case '"':
			end := scanJSONStringEnd(prefix, i)
			if end < 0 {
				return ""
			}
			if depth == 1 && bytes.Equal(prefix[i:end+1], quotedKey) {
				if val, ok := decodeJSONStringAfterKey(prefix[end+1:]); ok {
					return strings.TrimSpace(val)
				}
			}
			i = end
		}
	}
	return ""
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

func decodeJSONStringAfterKey(afterKey []byte) (string, bool) {
	rest := bytes.TrimLeft(afterKey, " \t\r\n")
	if len(rest) == 0 || rest[0] != ':' {
		return "", false
	}
	rest = bytes.TrimLeft(rest[1:], " \t\r\n")
	if len(rest) == 0 || rest[0] != '"' {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(rest))
	var val string
	if err := dec.Decode(&val); err != nil {
		return "", false
	}
	return val, true
}

func findJSONKeyColon(b []byte, quotedKey string) int {
	key := []byte(quotedKey)
	pos := 0
	for pos < len(b) {
		rel := bytes.Index(b[pos:], key)
		if rel < 0 {
			return -1
		}
		absIdx := pos + rel
		rest := bytes.TrimLeft(b[absIdx+len(key):], " \t\r\n")
		if len(rest) > 0 && rest[0] == ':' {
			return absIdx
		}
		pos = absIdx + len(key)
	}
	return -1
}

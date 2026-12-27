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

// recoverOverflowPiEvent salvages the final assistant text, errorMessage, and
// stopReason from the bounded 64 KiB tail window of an overflowed (>4 MiB)
// agent_end, message_end, or turn_end line so ParsePiJSONL and ParseReviewVerdict
// still receive the final verdict or error instead of a content-free stub.
func recoverOverflowPiEvent(evType string, tail []byte, origBytes int) ([]byte, bool) {
	if len(tail) == 0 {
		return nil, false
	}
	switch evType {
	case "agent_end", "message_end", "turn_end":
	default:
		return nil, false
	}

	//Why: Restrict overflow field extraction strictly to the final assistant
	// message segment (starting at "role":"assistant" and ending before any
	// trailing "toolResults" or subsequent non-assistant "role") so tool-result
	// or user payload text in turn_end / message_end can never be misattributed
	// as the assistant's FinalText.
	assistantScope, ok := sliceLastAssistantSegment(tail, evType)
	if !ok {
		return nil, false
	}

	recoveredText := extractLastJSONStringField(assistantScope, "text")
	if len(recoveredText) > maxOverflowRecoveredTextBytes {
		recoveredText = truncateUTF8String(recoveredText, maxOverflowRecoveredTextBytes)
	}
	errorMsg := extractLastJSONStringField(assistantScope, "errorMessage")
	stopReason := extractLastJSONStringField(assistantScope, "stopReason")
	if recoveredText == "" && errorMsg == "" {
		return nil, false
	}

	type textBlock struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	type recoveredMsg struct {
		Role         string      `json:"role"`
		Content      []textBlock `json:"content,omitempty"`
		StopReason   string      `json:"stopReason,omitempty"`
		ErrorMessage string      `json:"errorMessage,omitempty"`
	}
	msg := recoveredMsg{
		Role:         "assistant",
		StopReason:   stopReason,
		ErrorMessage: errorMsg,
	}
	if recoveredText != "" {
		msg.Content = []textBlock{{Type: "text", Text: recoveredText}}
	}

	if evType == "agent_end" {
		b, err := json.Marshal(struct {
			Type          string         `json:"type"`
			Messages      []recoveredMsg `json:"messages"`
			Compacted     bool           `json:"compacted"`
			Truncated     bool           `json:"truncated"`
			OriginalBytes int            `json:"original_bytes"`
		}{
			Type:          evType,
			Messages:      []recoveredMsg{msg},
			Compacted:     true,
			Truncated:     true,
			OriginalBytes: origBytes,
		})
		return b, err == nil
	}

	b, err := json.Marshal(struct {
		Type          string       `json:"type"`
		Message       recoveredMsg `json:"message"`
		Compacted     bool         `json:"compacted"`
		Truncated     bool         `json:"truncated"`
		OriginalBytes int          `json:"original_bytes"`
	}{
		Type:          evType,
		Message:       msg,
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
	return b, err == nil
}

// extractLastJSONStringField scans tail from right to left for `"<key>":"..."`
// and decodes the last valid non-empty JSON string value.
func extractLastJSONStringField(tail []byte, key string) string {
	needle := []byte(`"` + key + `"`)
	end := len(tail)
	for end > 0 {
		idx := bytes.LastIndex(tail[:end], needle)
		if idx < 0 {
			return ""
		}
		rest := bytes.TrimLeft(tail[idx+len(needle):], " \t\r\n")
		if len(rest) > 0 && rest[0] == ':' {
			rest = bytes.TrimLeft(rest[1:], " \t\r\n")
			if len(rest) > 0 && rest[0] == '"' {
				dec := json.NewDecoder(bytes.NewReader(rest))
				var val string
				if err := dec.Decode(&val); err == nil {
					if trimmed := strings.TrimSpace(val); trimmed != "" {
						return trimmed
					}
				}
			}
		}
		end = idx
	}
	return ""
}

// probeJSONEventType extracts the top-level `"type"` string field from a bounded
// JSON object prefix while respecting brace depth and string literals so nested
// `"type"` fields (e.g. inside `content` blocks) never trigger false classifications.
func probeJSONEventType(prefix []byte) string {
	if len(prefix) > overflowTypeProbeBytes {
		prefix = prefix[:overflowTypeProbeBytes]
	}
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
			if depth == 1 && bytes.Equal(prefix[i:end+1], []byte(`"type"`)) {
				rest := bytes.TrimLeft(prefix[end+1:], " \t\r\n")
				if len(rest) > 0 && rest[0] == ':' {
					rest = bytes.TrimLeft(rest[1:], " \t\r\n")
					if len(rest) > 0 && rest[0] == '"' {
						dec := json.NewDecoder(bytes.NewReader(rest))
						var evType string
						if err := dec.Decode(&evType); err == nil {
							return strings.TrimSpace(evType)
						}
					}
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

// sliceLastAssistantSegment locates the last `"role":"assistant"` marker in tail
// and trims the slice before any trailing `"toolResults"` key (for turn_end) or
// subsequent non-assistant `"role"` key so tool outputs never bleed into recovery.
func sliceLastAssistantSegment(tail []byte, evType string) ([]byte, bool) {
	roleKey := []byte(`"role"`)
	end := len(tail)
	start := -1
	for end > 0 {
		idx := bytes.LastIndex(tail[:end], roleKey)
		if idx < 0 {
			return nil, false
		}
		if val, ok := decodeJSONStringAfterKey(tail[idx+len(roleKey):]); ok && strings.EqualFold(strings.TrimSpace(val), "assistant") {
			start = idx
			break
		}
		end = idx
	}
	if start < 0 {
		return nil, false
	}
	seg := tail[start:]

	if evType == "turn_end" {
		if trIdx := findJSONKeyColon(seg, `"toolResults"`); trIdx >= 0 {
			seg = seg[:trIdx]
		}
	}

	// Trim before any subsequent non-assistant "role":"..." object in the tail.
	searchFrom := len(roleKey)
	for searchFrom < len(seg) {
		rel := bytes.Index(seg[searchFrom:], roleKey)
		if rel < 0 {
			break
		}
		absIdx := searchFrom + rel
		if val, ok := decodeJSONStringAfterKey(seg[absIdx+len(roleKey):]); ok && !strings.EqualFold(strings.TrimSpace(val), "assistant") {
			seg = seg[:absIdx]
			break
		}
		searchFrom = absIdx + len(roleKey)
	}
	return seg, true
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

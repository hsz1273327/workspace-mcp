package subagent

import (
	"bytes"
	"encoding/json"
)

type assistantBlockHdr struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	Thinking  string          `json:"thinking,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// collectBoundedContentBlocks scans a JSON array of assistant content blocks with
// zero-copy element slicing, skipping null/empty items and capping retained blocks
// at maxCompactContentBlocks while still preserving the final text block if any.
// Why: Unmarshaling an 8 MiB `[null,null,...]` array (~1.6M elements) directly into
// []json.RawMessage + []parsedBlock would allocate ~260-300 MB per line and break
// the 512 MiB container budget under 3 concurrent workers.
func collectBoundedContentBlocks(trimmed []byte) (kept [][]byte, omittedBlocks int, ok bool) {
	var lastOverflowText []byte
	n := iterJSONArrayElements(trimmed, func(elem json.RawMessage) {
		if len(elem) == 0 || bytes.Equal(elem, []byte("null")) {
			return
		}
		if len(kept) < maxCompactContentBlocks {
			if kept == nil {
				kept = make([][]byte, 0, 16)
			}
			kept = append(kept, bytes.Clone(elem))
			return
		}
		omittedBlocks++
		if elem[0] == '{' && bytes.Contains(elem, []byte(`"text"`)) {
			var t struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(elem, &t) == nil && t.Type == "text" {
				lastOverflowText = bytes.Clone(elem)
			}
		}
	})
	if n < 0 {
		return nil, 0, false
	}
	if lastOverflowText != nil {
		kept = append(kept, lastOverflowText)
		omittedBlocks--
	}
	return kept, omittedBlocks, true
}

// countKeptTextBlocks locates the final text block index and total text block count
// across bounded kept blocks (<=maxCompactContentBlocks+1) by decoding only the
// type tag rather than full Text/Thinking/Arguments payloads up front.
func countKeptTextBlocks(kept [][]byte) (lastTextIdx, count int) {
	lastTextIdx = -1
	for idx, rb := range kept {
		if len(rb) == 0 || rb[0] != '{' {
			continue
		}
		var t struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(rb, &t) == nil && t.Type == "text" {
			lastTextIdx = idx
			count++
		}
	}
	return lastTextIdx, count
}

func compactNonTextBlock(rb []byte, hdr *assistantBlockHdr) json.RawMessage {
	switch hdr.Type {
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
		if b, err := marshalCompactJSON(stub); err == nil {
			return b
		}
		return nil
	case "toolCall":
		stub := struct {
			Type      string          `json:"type"`
			ID        json.RawMessage `json:"id,omitempty"`
			Name      json.RawMessage `json:"name,omitempty"`
			Arguments json.RawMessage `json:"arguments,omitempty"`
		}{
			Type:      "toolCall",
			ID:        boundMetaJSONString(hdr.ID),
			Name:      boundMetaJSONString(hdr.Name),
			Arguments: compactRawJSONValue(hdr.Arguments, maxCompactToolArgsBytes),
		}
		if b, err := marshalCompactJSON(stub); err == nil {
			return b
		}
		return nil
	default:
		return compactRawJSONValue(rb, maxCompactOtherBlockBytes)
	}
}

func compactAssistantContent(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return marshalBoundedJSONStringHeadTail(s, maxCompactAssistantTextBytes)
		}
		return trimmed
	}
	if trimmed[0] != '[' {
		return compactRawJSONValue(trimmed, maxCompactOtherBlockBytes)
	}
	kept, omittedBlocks, ok := collectBoundedContentBlocks(trimmed)
	if !ok {
		return compactRawJSONValue(trimmed, maxCompactOtherBlockBytes)
	}
	lastTextIdx, remainingTextBlocks := countKeptTextBlocks(kept)
	out := make([]json.RawMessage, 0, len(kept))
	//Why: Enforce separate encoded-byte budgets for text (512 KiB) and non-text
	// blocks (128 KiB), and reserve minFinalTextBlockBytes (64 KiB) for the last
	// text block so an oversized early block never drops the final review verdict.
	remainingTextEncoded := maxCompactAssistantTextBytes
	remainingNonTextEncoded := maxCompactNonTextBlocksBytes
	omittedTextBytes := 0
	for idx, rb := range kept {
		var hdr assistantBlockHdr
		if len(rb) == 0 || rb[0] != '{' || json.Unmarshal(rb, &hdr) != nil {
			compacted := compactRawJSONValue(rb, maxCompactOtherBlockBytes)
			if len(compacted) > 0 && len(compacted)+1 <= remainingNonTextEncoded {
				remainingNonTextEncoded -= len(compacted) + 1
				out = append(out, compacted)
			}
			continue
		}
		if hdr.Type == "text" {
			blockBudget := remainingTextEncoded
			if idx < lastTextIdx {
				earlierAvail := remainingTextEncoded - minFinalTextBlockBytes - 128
				if earlierAvail < 128 {
					omittedTextBytes += len(hdr.Text)
					remainingTextBlocks--
					continue
				}
				blockBudget = earlierAvail / max(1, remainingTextBlocks-1)
				if blockBudget < 128 {
					blockBudget = 128
				}
			} else if omittedTextBytes > 0 {
				if m, err := marshalCompactJSON(struct {
					Type          string `json:"type"`
					Text          string `json:"text"`
					Truncated     bool   `json:"truncated"`
					OriginalBytes int    `json:"original_bytes"`
				}{Type: "text", Text: "", Truncated: true, OriginalBytes: omittedTextBytes}); err == nil && len(m)+1 < remainingTextEncoded {
					remainingTextEncoded -= len(m) + 1
					out = append(out, m)
					blockBudget = remainingTextEncoded
				}
			}
			remainingTextBlocks--
			if blockBudget <= 64 {
				continue
			}
			var b json.RawMessage
			if idx == lastTextIdx {
				b = marshalBoundedTextBlockHeadTail(hdr.Text, blockBudget)
			} else {
				b = marshalBoundedTextBlock(hdr.Text, blockBudget)
			}
			if len(b) > 0 {
				remainingTextEncoded -= len(b) + 1
				out = append(out, b)
			}
			continue
		}
		if b := compactNonTextBlock(rb, &hdr); len(b) > 0 && len(b)+1 <= remainingNonTextEncoded {
			remainingNonTextEncoded -= len(b) + 1
			out = append(out, b)
		}
	}
	if omittedBlocks > 0 {
		//Why: Always append the tiny (~60 B) block-cap truncation marker even if
		// non-text blocks filled their 128 KiB budget; total output stays well under 1 MiB.
		if m, err := marshalCompactJSON(struct {
			Type          string `json:"type"`
			Truncated     bool   `json:"truncated"`
			OmittedBlocks int    `json:"omitted_blocks"`
		}{Type: "truncated", Truncated: true, OmittedBlocks: omittedBlocks}); err == nil {
			out = append(out, m)
		}
	}
	b, err := marshalCompactJSON(out)
	if err != nil {
		return raw
	}
	return b
}

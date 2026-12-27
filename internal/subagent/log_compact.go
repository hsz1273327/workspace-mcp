package subagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	// defaultMaxCompactLineBytes caps the per-line buffer inside StreamLogCompactor
	// to match Engine.Run's 4 MiB capture ceiling while still decoding real multi-hundred-KB
	// agent_end snapshots so the last assistant message can be preserved cleanly.
	defaultMaxCompactLineBytes     = 4 * 1024 * 1024
	maxCompactToolArgsBytes        = 2048
	maxCompactToolResultBytes      = 2048
	maxCompactThinkingBytes        = 512
	maxCompactOtherBlockBytes      = 1024
	maxCompactUsageBytes           = 512
	maxCompactUnknownEventBytes    = 4096
	maxCompactNonJSONOverflowBytes = 4096
	overflowTypeProbeBytes         = 512
)

// LogCompactingDriver is optionally implemented by an AgentDriver that emits
// verbose streaming JSONL output (such as `pi --mode json`) and can compact
// individual lines before task-log persistence while preserving parser fidelity.
type LogCompactingDriver interface {
	CompactLogLine(line []byte) ([]byte, bool)
}

// CompactLogLine implements LogCompactingDriver for PiDriver.
func (d *PiDriver) CompactLogLine(line []byte) ([]byte, bool) {
	return CompactPiJSONLLine(line)
}

// NewLogCompactor returns a streaming line compactor backed by the engine's active
// AgentDriver when preserveRaw is false and the driver implements LogCompactingDriver.
// Returns nil when preserveRaw is true (e.g. logging.level=debug) or compaction is unsupported.
func (e *Engine) NewLogCompactor(dst io.Writer, preserveRaw bool) *StreamLogCompactor {
	if preserveRaw || e == nil || dst == nil {
		return nil
	}
	cd, ok := e.activeDriver().(LogCompactingDriver)
	if !ok {
		return nil
	}
	return NewStreamLogCompactor(dst, cd.CompactLogLine)
}

// StreamLogCompactor frames arbitrary streaming Write chunks into bounded LF-delimited
// lines, compacts each line via compactLine, and forwards retained lines to dst.
// Why: Sitting strictly downstream of task.redactingWriter ensures every secret
// (including multi-layer JSON-escaped secrets across chunk boundaries) is already
// scrubbed before any line filtering or truncation occurs.
type StreamLogCompactor struct {
	mu           sync.Mutex
	dst          io.Writer
	compactLine  func([]byte) ([]byte, bool)
	maxLineBytes int

	buf            []byte
	overflowing    bool
	overflowBytes  int
	overflowJSON   bool
	overflowType   string
	overflowPrefix []byte
}

// NewStreamLogCompactor constructs a bounded-memory streaming line compactor.
func NewStreamLogCompactor(dst io.Writer, compactLine func([]byte) ([]byte, bool)) *StreamLogCompactor {
	return newStreamLogCompactorWithLimit(dst, compactLine, defaultMaxCompactLineBytes)
}

// NewPiLogCompactor constructs a streaming compactor for `pi --mode json` JSONL streams.
func NewPiLogCompactor(dst io.Writer) *StreamLogCompactor {
	return NewStreamLogCompactor(dst, CompactPiJSONLLine)
}

func newStreamLogCompactorWithLimit(dst io.Writer, compactLine func([]byte) ([]byte, bool), maxLineBytes int) *StreamLogCompactor {
	if maxLineBytes <= 0 {
		maxLineBytes = defaultMaxCompactLineBytes
	}
	return &StreamLogCompactor{
		dst:          dst,
		compactLine:  compactLine,
		maxLineBytes: maxLineBytes,
	}
}

// Write frames p into lines and compacts complete lines immediately.
func (c *StreamLogCompactor) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	rem := p
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		if nl < 0 {
			c.appendFragmentLocked(rem)
			break
		}
		c.appendFragmentLocked(rem[:nl])
		if err := c.finishLineLocked(); err != nil {
			return 0, err
		}
		rem = rem[nl+1:]
	}
	return len(p), nil
}

// Flush compacts and emits any trailing line fragment without a terminating newline.
func (c *StreamLogCompactor) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.overflowing && len(c.buf) == 0 {
		return nil
	}
	return c.finishLineLocked()
}

func (c *StreamLogCompactor) appendFragmentLocked(frag []byte) {
	if len(frag) == 0 {
		return
	}
	if c.overflowing {
		c.overflowBytes += len(frag)
		return
	}
	if len(c.buf)+len(frag) <= c.maxLineBytes {
		c.buf = append(c.buf, frag...)
		return
	}
	//Why: Enter bounded overflow drain mode instead of growing c.buf unboundedly
	// so a malformed or adversarial multi-100-MiB line without '\n' cannot OOM the server.
	origLen := len(c.buf) + len(frag)
	if len(c.buf) < maxCompactNonJSONOverflowBytes {
		need := maxCompactNonJSONOverflowBytes - len(c.buf)
		if need > len(frag) {
			need = len(frag)
		}
		c.buf = append(c.buf, frag[:need]...)
	}
	c.overflowing = true
	c.overflowBytes = origLen
	trimmedLeft := bytes.TrimLeft(c.buf, " \t\r")
	c.overflowJSON = len(trimmedLeft) > 0 && trimmedLeft[0] == '{'
	if c.overflowJSON {
		c.overflowType = probeJSONEventType(trimmedLeft)
	} else {
		prefix := c.buf
		if len(prefix) > maxCompactNonJSONOverflowBytes {
			prefix = prefix[:maxCompactNonJSONOverflowBytes]
		}
		c.overflowPrefix = append(c.overflowPrefix[:0], prefix...)
	}
	c.buf = c.buf[:0]
}

func (c *StreamLogCompactor) finishLineLocked() error {
	if c.overflowing {
		origBytes := c.overflowBytes
		isJSON := c.overflowJSON
		evType := c.overflowType
		prefix := c.overflowPrefix
		c.overflowing = false
		c.overflowBytes = 0
		c.overflowJSON = false
		c.overflowType = ""
		c.overflowPrefix = c.overflowPrefix[:0]

		if isJSON {
			if isDroppablePiEventType(evType) {
				return nil
			}
			if evType == "" {
				evType = "unknown"
			}
			stub, err := marshalCompactedStub(evType, origBytes)
			if err != nil {
				return nil
			}
			return c.emitLineLocked(stub)
		}
		trimmedPrefix := compactTruncateUTF8Bytes(prefix, maxCompactNonJSONOverflowBytes)
		line := fmt.Sprintf("%s ... [truncated %d bytes]", strings.TrimRight(trimmedPrefix, "\r"), origBytes)
		return c.emitLineLocked([]byte(line))
	}

	line := bytes.TrimSuffix(c.buf, []byte{'\r'})
	c.buf = c.buf[:0]
	if c.compactLine == nil {
		if len(line) == 0 {
			return nil
		}
		return c.emitLineLocked(line)
	}
	out, keep := c.compactLine(line)
	if !keep || len(out) == 0 {
		return nil
	}
	return c.emitLineLocked(out)
}

func (c *StreamLogCompactor) emitLineLocked(line []byte) error {
	if c.dst == nil {
		return nil
	}
	out := make([]byte, len(line)+1)
	copy(out, line)
	out[len(line)] = '\n'
	_, err := c.dst.Write(out)
	return err
}

func isDroppablePiEventType(evType string) bool {
	switch evType {
	case "message_update", "tool_execution_update", "message_start", "turn_start", "agent_start":
		return true
	default:
		return false
	}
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

func probeJSONEventType(prefix []byte) string {
	if len(prefix) > overflowTypeProbeBytes {
		prefix = prefix[:overflowTypeProbeBytes]
	}
	key := []byte(`"type"`)
	idx := bytes.Index(prefix, key)
	if idx < 0 {
		return ""
	}
	rest := bytes.TrimSpace(prefix[idx+len(key):])
	if len(rest) == 0 || rest[0] != ':' {
		return ""
	}
	rest = bytes.TrimSpace(rest[1:])
	if len(rest) == 0 || rest[0] != '"' {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(rest))
	var evType string
	if err := dec.Decode(&evType); err != nil {
		return ""
	}
	return strings.TrimSpace(evType)
}

// compactTruncateUTF8Bytes returns a valid UTF-8 string prefix of raw bounded to
// maxBytes, trimming any trailing incomplete multi-byte rune left by an
// upstream byte-length slice (e.g. overflow prefix capture).
func compactTruncateUTF8Bytes(raw []byte, maxBytes int) string {
	if maxBytes > 0 && len(raw) > maxBytes {
		raw = raw[:maxBytes]
	}
	for len(raw) > 0 && !utf8.Valid(raw) {
		r, size := utf8.DecodeLastRune(raw)
		if r == utf8.RuneError && size == 1 {
			raw = raw[:len(raw)-1]
			continue
		}
		break
	}
	return strings.ToValidUTF8(string(raw), "")
}

func truncateUTF8String(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

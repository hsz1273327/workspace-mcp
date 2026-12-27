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
	// defaultMaxCompactLineBytes caps the per-line buffer inside StreamLogCompactor.
	// Why: 8 MiB is >12x larger than observed production pi lines (662 KiB max) while
	// bounding worst-case transient json.Unmarshal heap amplification well inside a
	// 512 MiB container budget (3 concurrent workers). Lines above maxRetainedCompactBufCap
	// (64 KiB) release c.buf immediately after processing so steady-state memory stays
	// near zero, while >8 MiB lines trip a simple OOM circuit breaker emitting a minimal stub.
	defaultMaxCompactLineBytes = 8 * 1024 * 1024
	// maxCompactedOutputLineBytes enforces a strict upper bound on every compacted
	// JSONL line written to disk, staying strictly below internal/task's
	// maxJSONLLineBytes (2 MiB) so live summary streaming never skips a compacted line.
	maxCompactedOutputLineBytes    = 1 * 1024 * 1024
	maxCompactAssistantTextBytes   = 512 * 1024
	maxCompactNonTextBlocksBytes   = 128 * 1024
	maxCompactToolArgsBytes        = 2048
	maxCompactToolResultBytes      = 2048
	maxCompactContentBlocks        = 256
	maxCompactThinkingBytes        = 512
	maxCompactOtherBlockBytes      = 1024
	maxCompactUsageBytes           = 512
	maxCompactMetaStringBytes      = 256
	minFinalTextBlockBytes         = 64 * 1024
	maxCompactErrorBytes           = 64 * 1024
	maxCompactUnknownEventBytes    = 4096
	maxCompactNonJSONOverflowBytes = 4096
	overflowTypeProbeBytes         = 512
	maxRetainedCompactBufCap       = 64 * 1024
)

// LogCompactingDriver is optionally implemented by an AgentDriver that emits
// verbose streaming JSONL output (such as `pi --mode json`) and can compact
// individual lines before task-log persistence while preserving parser fidelity.
type LogCompactingDriver interface {
	CompactLogLine(line []byte) ([]byte, bool)
}

// LogPrefixDropper is optionally implemented alongside LogCompactingDriver to
// classify droppable streaming lines (such as `message_update` / `*_delta`) from
// a bounded line prefix so StreamLogCompactor can discard the rest of the line
// without buffering or JSON-unmarshaling it.
type LogPrefixDropper interface {
	ShouldDropLogLinePrefix(prefix []byte) bool
}

// CompactLogLine implements LogCompactingDriver for PiDriver.
func (d *PiDriver) CompactLogLine(line []byte) ([]byte, bool) {
	return CompactPiJSONLLine(line)
}

// ShouldDropLogLinePrefix implements LogPrefixDropper for PiDriver.
func (d *PiDriver) ShouldDropLogLinePrefix(prefix []byte) bool {
	return ShouldDropPiJSONLPrefix(prefix)
}

// NewLogCompactor returns a streaming line compactor backed by the engine's active
// AgentDriver when preserveRaw is false and the driver implements LogCompactingDriver.
// Returns nil when preserveRaw is true (e.g. logging.level=debug) or compaction is unsupported.
func (e *Engine) NewLogCompactor(dst io.Writer, preserveRaw bool) *StreamLogCompactor {
	if preserveRaw || e == nil || dst == nil {
		return nil
	}
	drv := e.activeDriver()
	cd, ok := drv.(LogCompactingDriver)
	if !ok {
		return nil
	}
	var dropPrefix func([]byte) bool
	if pd, ok := drv.(LogPrefixDropper); ok {
		dropPrefix = pd.ShouldDropLogLinePrefix
	}
	return newStreamLogCompactor(dst, cd.CompactLogLine, dropPrefix, defaultMaxCompactLineBytes)
}

// StreamLogCompactor frames arbitrary streaming Write chunks into bounded LF-delimited
// lines, discards known-droppable streaming events without buffering/parsing, compacts
// retained lines via compactLine, and forwards retained lines to dst.
// Why: Sitting strictly downstream of task.redactingWriter ensures every secret
// (including multi-layer JSON-escaped secrets across chunk boundaries) is already
// scrubbed before any line filtering or truncation occurs.
type StreamLogCompactor struct {
	mu           sync.Mutex
	dst          io.Writer
	compactLine  func([]byte) ([]byte, bool)
	dropPrefix   func([]byte) bool
	maxLineBytes int

	buf            []byte
	dropping       bool
	prefixChecked  bool
	overflowing    bool
	overflowBytes  int
	overflowJSON   bool
	overflowType   string
	overflowPrefix []byte
}

// NewStreamLogCompactor constructs a bounded-memory streaming line compactor.
func NewStreamLogCompactor(dst io.Writer, compactLine func([]byte) ([]byte, bool)) *StreamLogCompactor {
	return newStreamLogCompactor(dst, compactLine, nil, defaultMaxCompactLineBytes)
}

// NewPiLogCompactor constructs a streaming compactor for `pi --mode json` JSONL streams.
func NewPiLogCompactor(dst io.Writer) *StreamLogCompactor {
	return newStreamLogCompactor(dst, CompactPiJSONLLine, ShouldDropPiJSONLPrefix, defaultMaxCompactLineBytes)
}

func newStreamLogCompactorWithLimit(dst io.Writer, compactLine func([]byte) ([]byte, bool), maxLineBytes int) *StreamLogCompactor {
	return newStreamLogCompactor(dst, compactLine, ShouldDropPiJSONLPrefix, maxLineBytes)
}

func newStreamLogCompactor(
	dst io.Writer,
	compactLine func([]byte) ([]byte, bool),
	dropPrefix func([]byte) bool,
	maxLineBytes int,
) *StreamLogCompactor {
	if maxLineBytes <= 0 {
		maxLineBytes = defaultMaxCompactLineBytes
	}
	return &StreamLogCompactor{
		dst:          dst,
		compactLine:  compactLine,
		dropPrefix:   dropPrefix,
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

// Flush compacts and emits any trailing line fragment without a terminating newline,
// then releases internal buffer capacities so retained completed tasks do not pin
// multi-MiB backing arrays in memory.
func (c *StreamLogCompactor) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.releaseBuffersLocked()
	if c.dropping {
		c.resetLineStateLocked()
		return nil
	}
	if !c.overflowing && len(c.buf) == 0 {
		return nil
	}
	return c.finishLineLocked()
}

func (c *StreamLogCompactor) releaseBuffersLocked() {
	c.buf = nil
	c.overflowPrefix = nil
}

func (c *StreamLogCompactor) appendFragmentLocked(frag []byte) {
	if len(frag) == 0 || c.dropping {
		return
	}
	if c.overflowing {
		c.overflowBytes += len(frag)
		return
	}

	//Why: Classify high-frequency droppable events (e.g. message_update / thinking_delta)
	// from the first 512 bytes BEFORE copying into c.buf or running json.Unmarshal so
	// streaming deltas incur zero line buffering and zero JSON decode overhead.
	if !c.prefixChecked && c.dropPrefix != nil {
		if c.tryEarlyDropLocked(frag) {
			return
		}
	}

	if len(c.buf)+len(frag) <= c.maxLineBytes {
		c.buf = append(c.buf, frag...)
		return
	}
	c.enterOverflowLocked(frag)
}

func (c *StreamLogCompactor) tryEarlyDropLocked(frag []byte) bool {
	if len(c.buf) == 0 {
		probe := frag
		if len(probe) > overflowTypeProbeBytes {
			probe = probe[:overflowTypeProbeBytes]
		}
		if c.dropPrefix(probe) {
			c.dropping = true
			c.prefixChecked = true
			return true
		}
		if len(frag) >= overflowTypeProbeBytes {
			c.prefixChecked = true
		}
		return false
	}

	need := overflowTypeProbeBytes - len(c.buf)
	if need > 0 {
		if need > len(frag) {
			need = len(frag)
		}
		var scratch [overflowTypeProbeBytes]byte
		n := copy(scratch[:], c.buf)
		n += copy(scratch[n:], frag[:need])
		if c.dropPrefix(scratch[:n]) {
			c.dropping = true
			c.prefixChecked = true
			c.buf = c.buf[:0]
			return true
		}
		if n >= overflowTypeProbeBytes {
			c.prefixChecked = true
		}
	}
	return false
}

func (c *StreamLogCompactor) enterOverflowLocked(frag []byte) {
	//Why: Enter bounded overflow drain mode instead of growing c.buf unboundedly
	// so a malformed or adversarial multi-100-MiB line without '\n' cannot OOM the server.
	origLen := len(c.buf) + len(frag)
	// Capture a small head prefix (up to 4 KiB) to classify JSON vs non-JSON,
	// probe top-level "type", or preserve a bounded UTF-8 prefix for non-JSON stderr.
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
		c.overflowPrefix = nil
	} else {
		prefix := c.buf
		if len(prefix) > maxCompactNonJSONOverflowBytes {
			prefix = prefix[:maxCompactNonJSONOverflowBytes]
		}
		c.overflowPrefix = append(c.overflowPrefix[:0], prefix...)
	}
	c.buf = nil
}

func (c *StreamLogCompactor) resetLineStateLocked() {
	if cap(c.buf) > maxRetainedCompactBufCap {
		c.buf = nil
	} else {
		c.buf = c.buf[:0]
	}
	c.dropping = false
	c.prefixChecked = false
	c.overflowing = false
	c.overflowBytes = 0
	c.overflowJSON = false
	c.overflowType = ""
	c.overflowPrefix = nil
}

func (c *StreamLogCompactor) finishLineLocked() error {
	if c.dropping {
		c.resetLineStateLocked()
		return nil
	}
	if c.overflowing {
		origBytes := c.overflowBytes
		isJSON := c.overflowJSON
		evType := c.overflowType
		head := c.overflowPrefix
		c.resetLineStateLocked()

		if isJSON {
			if isDroppablePiEventType(evType) {
				return nil
			}
			if evType == "" {
				evType = "unknown"
			}
			//Why: Lines exceeding the 8 MiB single-line ceiling trip the OOM circuit
			// breaker directly with a minimal stub instead of fragile partial-JSON
			// salvage; pi already emits preceding message_end events before agent_end.
			stub, err := marshalCompactedStub(evType, origBytes)
			if err != nil {
				return nil
			}
			return c.emitLineLocked(stub)
		}
		trimmedPrefix := compactTruncateUTF8Bytes(head, maxCompactNonJSONOverflowBytes)
		line := fmt.Sprintf("%s ... [truncated %d bytes]", strings.TrimRight(trimmedPrefix, "\r"), origBytes)
		return c.emitLineLocked([]byte(line))
	}

	line := bytes.TrimSuffix(c.buf, []byte{'\r'})
	origBytes := len(line)
	defer func() {
		if cap(c.buf) > maxRetainedCompactBufCap {
			c.buf = nil
		} else {
			c.buf = c.buf[:0]
		}
		c.prefixChecked = false
	}()
	if c.compactLine == nil {
		if len(line) == 0 {
			return nil
		}
		return c.emitBoundedLineLocked(line, "unknown", origBytes)
	}
	out, keep := c.compactLine(line)
	if !keep || len(out) == 0 {
		return nil
	}
	return c.emitBoundedLineLocked(out, probeJSONEventType(out), origBytes)
}

// emitBoundedLineLocked enforces the hard maxCompactedOutputLineBytes ceiling
// (1 MiB, strictly below task's 2 MiB maxJSONLLineBytes) so compacted output can
// never silently exceed downstream line-reading limits.
func (c *StreamLogCompactor) emitBoundedLineLocked(out []byte, evType string, origBytes int) error {
	if len(out) <= maxCompactedOutputLineBytes {
		return c.emitLineLocked(out)
	}
	trimmed := bytes.TrimLeft(out, " \t\r")
	if len(trimmed) > 0 && trimmed[0] == '{' {
		if evType == "" {
			evType = "unknown"
		}
		stub, err := marshalCompactedStub(evType, origBytes)
		if err != nil {
			return nil
		}
		return c.emitLineLocked(stub)
	}
	truncated := compactTruncateUTF8Bytes(out, maxCompactNonJSONOverflowBytes)
	line := fmt.Sprintf("%s ... [truncated %d bytes]", strings.TrimRight(truncated, "\r"), origBytes)
	return c.emitLineLocked([]byte(line))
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

// marshalCompactJSON encodes v without Go's default HTML escaping (<, >, &) so
// code diffs and markdown in JSONL logs do not bloat up to 6x via \u003c/\u003e/\u0026.
func marshalCompactJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func marshalCompactedStub(evType string, origBytes int) ([]byte, error) {
	evType = strings.TrimSpace(evType)
	if evType == "" {
		evType = "unknown"
	}
	return marshalCompactJSON(struct {
		Type          json.RawMessage `json:"type"`
		Compacted     bool            `json:"compacted"`
		Truncated     bool            `json:"truncated"`
		OriginalBytes int             `json:"original_bytes"`
	}{
		Type:          marshalBoundedJSONString(evType, maxCompactMetaStringBytes),
		Compacted:     true,
		Truncated:     true,
		OriginalBytes: origBytes,
	})
}

// probeJSONEventType extracts the top-level `"type"` string field from a bounded
// JSON object prefix while respecting brace depth and string literals.
func probeJSONEventType(prefix []byte) string {
	if len(prefix) > overflowTypeProbeBytes {
		prefix = prefix[:overflowTypeProbeBytes]
	}
	trimmed := bytes.TrimLeft(prefix, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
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
			if depth == 1 && bytes.Equal(trimmed[i:end+1], []byte(`"type"`)) {
				rest := bytes.TrimLeft(trimmed[end+1:], " \t\r\n")
				if len(rest) > 0 && rest[0] == ':' {
					rest = bytes.TrimLeft(rest[1:], " \t\r\n")
					if len(rest) > 0 && rest[0] == '"' {
						valEnd := scanJSONStringEnd(rest, 0)
						if valEnd < 0 {
							return ""
						}
						var val string
						if err := json.Unmarshal(rest[:valEnd+1], &val); err == nil {
							return strings.TrimSpace(val)
						}
						return ""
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

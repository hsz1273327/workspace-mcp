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
	defaultMaxCompactLineBytes = 4 * 1024 * 1024
	// maxCompactedOutputLineBytes enforces a strict upper bound on every compacted
	// JSONL line written to disk, staying strictly below internal/task's
	// maxJSONLLineBytes (2 MiB) so live summary streaming never skips a compacted line.
	maxCompactedOutputLineBytes    = 1 * 1024 * 1024
	maxCompactAssistantTextBytes   = 512 * 1024
	maxCompactNonTextBlocksBytes   = 128 * 1024
	maxCompactToolArgsBytes        = 2048
	maxCompactToolResultBytes      = 2048
	maxCompactThinkingBytes        = 512
	maxCompactOtherBlockBytes      = 1024
	maxCompactUsageBytes           = 512
	maxCompactUnknownEventBytes    = 4096
	maxCompactNonJSONOverflowBytes = 4096
	maxOverflowHeadBytes           = 64 * 1024
	maxOverflowTailBytes           = 256 * 1024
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
	overflowTail   []byte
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
	c.overflowTail = nil
}

func (c *StreamLogCompactor) appendFragmentLocked(frag []byte) {
	if len(frag) == 0 || c.dropping {
		return
	}
	if c.overflowing {
		c.overflowBytes += len(frag)
		if c.overflowJSON && !isDroppablePiEventType(c.overflowType) {
			if len(c.overflowPrefix) < maxOverflowHeadBytes {
				need := maxOverflowHeadBytes - len(c.overflowPrefix)
				if need > len(frag) {
					need = len(frag)
				}
				c.overflowPrefix = append(c.overflowPrefix, frag[:need]...)
			}
			c.appendOverflowTailLocked(frag)
		}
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
	bufTailStart := 0
	if len(c.buf) > maxOverflowTailBytes {
		bufTailStart = len(c.buf) - maxOverflowTailBytes
	}
	savedTail := append([]byte(nil), c.buf[bufTailStart:]...)

	// Capture bounded head prefix (up to maxOverflowHeadBytes for JSON, 4 KiB for non-JSON).
	headCap := maxOverflowHeadBytes
	if len(c.buf) < headCap {
		need := headCap - len(c.buf)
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
		headLen := len(c.buf)
		if headLen > maxOverflowHeadBytes {
			headLen = maxOverflowHeadBytes
		}
		c.overflowPrefix = append(c.overflowPrefix[:0], c.buf[:headLen]...)
		c.overflowType = probeJSONEventType(trimmedLeft)
		if !isDroppablePiEventType(c.overflowType) {
			c.overflowTail = c.overflowTail[:0]
			c.appendOverflowTailLocked(savedTail)
			c.appendOverflowTailLocked(frag)
		}
	} else {
		prefix := c.buf
		if len(prefix) > maxCompactNonJSONOverflowBytes {
			prefix = prefix[:maxCompactNonJSONOverflowBytes]
		}
		c.overflowPrefix = append(c.overflowPrefix[:0], prefix...)
	}
	c.buf = nil
}

func (c *StreamLogCompactor) appendOverflowTailLocked(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	if len(chunk) >= maxOverflowTailBytes {
		c.overflowTail = append(c.overflowTail[:0], chunk[len(chunk)-maxOverflowTailBytes:]...)
		return
	}
	total := len(c.overflowTail) + len(chunk)
	if total <= maxOverflowTailBytes {
		c.overflowTail = append(c.overflowTail, chunk...)
		return
	}
	drop := total - maxOverflowTailBytes
	copy(c.overflowTail, c.overflowTail[drop:])
	c.overflowTail = append(c.overflowTail[:len(c.overflowTail)-drop], chunk...)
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
	c.overflowTail = nil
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
		tail := c.overflowTail
		c.resetLineStateLocked()

		if isJSON {
			if isDroppablePiEventType(evType) {
				return nil
			}
			if evType == "" {
				evType = "unknown"
			}
			//Why: Structurally recover top-level parser-visible fields from bounded
			// head (64 KiB) or tail-array boundary (256 KiB) without heuristic substring
			// scanning; fall back to a bounded stub when recovery is not unambiguous.
			if recovered, ok := recoverOverflowPiEvent(evType, head, tail, origBytes); ok {
				return c.emitBoundedLineLocked(recovered, evType, origBytes)
			}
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

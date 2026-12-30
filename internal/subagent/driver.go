package subagent

import (
	"bytes"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// DriverBuildOptions passes Engine-resolved defaults and session settings into an AgentDriver.
type DriverBuildOptions struct {
	DefaultProvider string
	DefaultModel    string
	ReviewProvider  string
	ReviewModel     string
	SessionDir      string // resolved by Engine.dispatchSessionDir (may be empty)
}

// ParsedOutput captures structured fields extracted from a subagent CLI output stream
// (such as `pi --mode json` JSONL events).
type ParsedOutput struct {
	SessionID    string
	FinalText    string
	StopReason   string
	ErrorMessage string
	ToolCalls    []string
	EventCount   int
}

// AgentDriver isolates concrete CLI subagent argument construction and output parsing.
// v0.5.4 ships PiDriver; v0.6.0 can plug additional CLI drivers without modifying
// Engine, runner_direct, runner_docker, or MCP handlers.
type AgentDriver interface {
	Name() string
	Binary() string
	BuildArgs(req RunRequest, opts DriverBuildOptions) ([]string, error)
	ParseOutput(raw []byte) ParsedOutput
}

// FormatParsedSummary renders a concise, human- and agent-readable summary
// (session_id, stop_reason, tool_calls, error, final_text) suitable for async
// completion notification emails and bg_task footers.
// Why: Keep every structured metadata header field strictly single-line so multiline
// provider/tool ErrorMessage or tool names cannot forge synthetic "Stop Reason:" or
// "Session ID:" header lines parsed by task finalization.
func sanitizeSummaryHeaderField(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func FormatParsedSummary(parsed ParsedOutput) string {
	if parsed.SessionID == "" && parsed.StopReason == "" && len(parsed.ToolCalls) == 0 && parsed.ErrorMessage == "" && parsed.FinalText == "" {
		return ""
	}
	var b strings.Builder
	if sid := sanitizeSummaryHeaderField(parsed.SessionID); sid != "" {
		b.WriteString("Session ID: ")
		b.WriteString(sid)
		b.WriteString("\n")
	}
	if sr := sanitizeSummaryHeaderField(parsed.StopReason); sr != "" {
		b.WriteString("Stop Reason: ")
		b.WriteString(sr)
		b.WriteString("\n")
	}
	if len(parsed.ToolCalls) > 0 {
		seen := make(map[string]struct{}, len(parsed.ToolCalls))
		unique := make([]string, 0, len(parsed.ToolCalls))
		for _, tc := range parsed.ToolCalls {
			cleanTC := sanitizeSummaryHeaderField(tc)
			if cleanTC == "" {
				continue
			}
			if _, ok := seen[cleanTC]; !ok {
				seen[cleanTC] = struct{}{}
				unique = append(unique, cleanTC)
			}
		}
		if len(unique) > 0 {
			b.WriteString("Tool Calls: ")
			b.WriteString(strings.Join(unique, ", "))
			b.WriteString("\n")
		}
	}
	if errMsg := sanitizeSummaryHeaderField(parsed.ErrorMessage); errMsg != "" {
		b.WriteString("Error: ")
		b.WriteString(errMsg)
		b.WriteString("\n")
	}
	if parsed.FinalText != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Final Output:\n")
		b.WriteString(parsed.FinalText)
	}
	return strings.TrimSpace(b.String())
}

// FormatSubagentSummary parses a `pi --mode json` JSONL stream and renders a concise,
// human- and agent-readable summary suitable for async completion notifications and bg_task footers.
// Retained for backward compatibility; new callers should prefer Engine.FormatSummary.
func FormatSubagentSummary(raw []byte) string {
	return FormatParsedSummary(ParsePiJSONL(raw))
}

// ValidateSessionID ensures an optional session_id cannot inject CLI flags or path traversal.
func ValidateSessionID(sessionID string) error {
	trimmed := strings.TrimSpace(sessionID)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, "/\\ \t\r\n\x00") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("invalid session_id %q", sessionID)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type boundedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	if b.limit <= 0 {
		_, _ = b.buf.Write(p)
		return origLen, nil
	}
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = b.buf.Write(p)
	}
	return origLen, nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

// PreparedCommand bundles a ready-to-start *exec.Cmd with idempotent lifecycle hooks.
// Callers (such as Run or async dispatch_subagent) must invoke Release once execution completes,
// and may invoke Cancel on timeout/cancellation to terminate both the host process group and
// (in docker mode) the container-side pi process or ephemeral review container.
type PreparedCommand struct {
	Cmd     *exec.Cmd
	RunID   string
	Release func()
	Cancel  func()
	reaped  *procutil.ReapGuard
}

// MarkReaped records that Cmd.Wait() has returned and the host leader PID has been reaped,
// preventing subsequent Cancel() calls from signaling a potentially recycled PID/PGID while
// still allowing idempotent container-side cleanup to run.
func (p *PreparedCommand) MarkReaped() {
	if p != nil {
		p.reaped.MarkReaped()
	}
}

// PinProcessGroup pins the started leader PID via pidfd (when supported) inside
// the underlying ReapGuard for lifecycle tracking until ClosePin() runs; raw -pid
// signaling remains strictly gated on !reaped.
func (p *PreparedCommand) PinProcessGroup() bool {
	if p == nil || p.reaped == nil {
		return false
	}
	return p.reaped.Pin(p.Cmd)
}

// SafePostReapKill reports whether PinProcessGroup verified a race-free kernel
// handle (Windows HANDLE or Linux pidfd + pin) for Cmd.
func (p *PreparedCommand) SafePostReapKill() bool {
	if p == nil || p.reaped == nil {
		return false
	}
	return p.reaped.SafePostReapKill()
}

// ClosePin releases any active pidfd pin held by this PreparedCommand's ReapGuard.
func (p *PreparedCommand) ClosePin() {
	if p == nil || p.reaped == nil {
		return
	}
	p.reaped.ClosePin()
}

func (e *Engine) activeDriver() AgentDriver {
	if e != nil && e.driver != nil {
		return e.driver
	}
	bin := ""
	if e != nil {
		bin = e.binary
	}
	return NewPiDriver(bin)
}

// Driver returns the active AgentDriver configured on the engine (defaulting to PiDriver).
func (e *Engine) Driver() AgentDriver {
	if e == nil {
		return nil
	}
	return e.activeDriver()
}

// redactParsedOutput scrubs resolved LLM API keys from every decoded driver output
// field so single- or multi-layer JSON-escaped secrets (e.g. \u005f or \\u005f)
// cannot survive post-parse unescaping.
// Why: Parsing original raw bytes and then applying idempotent redaction once per
// decoded field closes multi-layer escape bypasses without rescanning "[REDACTED]".
func (e *Engine) redactParsedOutput(p ParsedOutput) ParsedOutput {
	if e == nil {
		return p
	}
	p.FinalText = e.RedactString(p.FinalText)
	p.SessionID = e.RedactString(p.SessionID)
	p.StopReason = e.RedactString(p.StopReason)
	p.ErrorMessage = e.RedactString(p.ErrorMessage)
	if len(p.ToolCalls) > 0 {
		calls := make([]string, len(p.ToolCalls))
		for i, tc := range p.ToolCalls {
			calls[i] = e.RedactString(tc)
		}
		p.ToolCalls = calls
	}
	return p
}

type escapeEdit struct {
	decStart int
	decEnd   int
	rawStart int
	rawEnd   int
}

// decodeJSONEscapeLayer performs one layer of JSON string escape decoding over
// raw, returning the decoded bytes and the sorted escape edit table. Returns
// (nil, nil) when no valid JSON escape sequences are present.
//
//Why: hand-rolled byte-offset-preserving escape decoder required to map redacted
// secret spans back to raw JSON bytes (encoding/json does not expose raw-to-decoded offsets).
func decodeJSONEscapeLayer(raw []byte) ([]byte, []escapeEdit) {
	var decoded []byte
	var edits []escapeEdit

	ensureDecoded := func(prefixEnd int) {
		if decoded == nil {
			decoded = make([]byte, 0, len(raw))
			decoded = append(decoded, raw[:prefixEnd]...)
		}
	}

	for i := 0; i < len(raw); {
		if raw[i] == '\\' && i+1 < len(raw) {
			switch raw[i+1] {
			case 'u':
				if i+6 <= len(raw) {
					if v1, ok := parseHex4(raw[i+2 : i+6]); ok {
						r := rune(v1)
						adv := 6
						//Why: Match encoding/json strictly: only combine a high surrogate
						// (0xD800-0xDBFF) with a following low surrogate (0xDC00-0xDFFF).
						// Any unpaired surrogate emits U+FFFD and advances only 6 bytes so a
						// following \uXXXX escape is decoded independently rather than swallowed.
						if r >= 0xD800 && r <= 0xDBFF {
							if i+12 <= len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
								if v2, ok2 := parseHex4(raw[i+8 : i+12]); ok2 && v2 >= 0xDC00 && v2 <= 0xDFFF {
									r = utf16.DecodeRune(r, rune(v2))
									adv = 12
								} else {
									r = utf8.RuneError
								}
							} else {
								r = utf8.RuneError
							}
						} else if r >= 0xDC00 && r <= 0xDFFF {
							r = utf8.RuneError
						}
						ensureDecoded(i)
						decStart := len(decoded)
						var buf [utf8.UTFMax]byte
						n := utf8.EncodeRune(buf[:], r)
						decoded = append(decoded, buf[:n]...)
						edits = append(edits, escapeEdit{
							decStart: decStart,
							decEnd:   len(decoded),
							rawStart: i,
							rawEnd:   i + adv,
						})
						i += adv
						continue
					}
				}
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				var b byte
				switch raw[i+1] {
				case '"', '\\', '/':
					b = raw[i+1]
				case 'b':
					b = '\b'
				case 'f':
					b = '\f'
				case 'n':
					b = '\n'
				case 'r':
					b = '\r'
				case 't':
					b = '\t'
				}
				ensureDecoded(i)
				decStart := len(decoded)
				decoded = append(decoded, b)
				edits = append(edits, escapeEdit{
					decStart: decStart,
					decEnd:   len(decoded),
					rawStart: i,
					rawEnd:   i + 2,
				})
				i += 2
				continue
			}
		}
		if decoded != nil {
			decoded = append(decoded, raw[i])
		}
		i++
	}
	return decoded, edits
}

func mapEditStart(edits []escapeEdit, dPos int) int {
	idx := sort.Search(len(edits), func(j int) bool {
		return edits[j].decEnd > dPos
	})
	if idx < len(edits) && dPos >= edits[idx].decStart {
		return edits[idx].rawStart
	}
	if idx == 0 {
		return dPos
	}
	prev := edits[idx-1]
	return prev.rawEnd + (dPos - prev.decEnd)
}

func mapEditEnd(edits []escapeEdit, dEnd int) int {
	dLast := dEnd - 1
	idx := sort.Search(len(edits), func(j int) bool {
		return edits[j].decEnd > dLast
	})
	if idx < len(edits) && dLast >= edits[idx].decStart {
		return edits[idx].rawEnd
	}
	if idx == 0 {
		return dLast + 1
	}
	prev := edits[idx-1]
	return prev.rawEnd + (dLast - prev.decEnd) + 1
}

// mapRangeThroughLayers composes back-mappings from layer depth (0-indexed)
// down to the original raw byte range [rStart, rEnd).
func mapRangeThroughLayers(editLayers [][]escapeEdit, depth, dStart, dEnd int) (int, int) {
	rStart, rEnd := dStart, dEnd
	for l := depth; l >= 0; l-- {
		rStart = mapEditStart(editLayers[l], rStart)
		rEnd = mapEditEnd(editLayers[l], rEnd)
	}
	return rStart, rEnd
}

// redactSecretsWithJSONEscapes scrubs both literal and multi-layer JSON-escaped
// secrets (e.g. \u005f, \\u005f, \\\\u005f, valid UTF-16 surrogate pairs, \/, \\)
// from raw in a single merged replacement pass over the original bytes.
// Why: Single-pass replacement over original raw preserves the placeholder non-rescan
// invariant (secrets like "RED" never corrupt "[REDACTED]") and avoids json.Unmarshal
// overhead/precision loss on truncated 4 MiB lines, stderr, and streaming buffers.
// Decoding is strictly bounded to security.MaxJSONEscapeDecodeDepth passes so
// adversarial linear-size \u005c chains (which only shrink by 5 bytes per pass)
// cannot trigger O(N^2) CPU/allocation DoS; scanning each decoded layer immediately
// and discarding it keeps peak memory O(len(raw)).
func redactSecretsWithJSONEscapes(raw []byte, secrets []string) []byte {
	if len(raw) == 0 || len(secrets) == 0 {
		return raw
	}
	if bytes.IndexByte(raw, '\\') < 0 {
		return security.RedactValues(raw, secrets)
	}

	curr, edits := decodeJSONEscapeLayer(raw)
	if len(edits) == 0 {
		// No valid JSON escapes present; avoid extra allocation and use literal redaction.
		return security.RedactValues(raw, secrets)
	}

	type byteSpan struct {
		start int
		end   int
	}
	pSpans := security.FindRedactedPlaceholderSpans(raw)
	needles := make([][]byte, 0, len(secrets))
	for _, secret := range secrets {
		if secret != "" {
			needles = append(needles, []byte(secret))
		}
	}
	if len(needles) == 0 {
		return raw
	}

	var spans []byteSpan
	// Collect literal matches directly in raw.
	for _, needle := range needles {
		for pos := 0; pos <= len(raw)-len(needle); {
			idx := bytes.Index(raw[pos:], needle)
			if idx < 0 {
				break
			}
			rStart := pos + idx
			rEnd := rStart + len(needle)
			if !security.SpanInsidePlaceholder(rStart, rEnd, pSpans) {
				spans = append(spans, byteSpan{start: rStart, end: rEnd})
			}
			//Why: Advance by 1 byte so overlapping/self-overlapping matches are
			// collected and merged below instead of leaking trailing secret bytes.
			pos = rStart + 1
		}
	}

	// Iteratively scan each decoded layer immediately and discard its buffer so
	// only edit tables are retained for back-mapping to raw byte ranges.
	var editLayers [][]escapeEdit
	for len(editLayers) < security.MaxJSONEscapeDecodeDepth {
		editLayers = append(editLayers, edits)
		depth := len(editLayers) - 1
		for _, needle := range needles {
			for pos := 0; pos <= len(curr)-len(needle); {
				idx := bytes.Index(curr[pos:], needle)
				if idx < 0 {
					break
				}
				dStart := pos + idx
				dEnd := dStart + len(needle)
				rStart, rEnd := mapRangeThroughLayers(editLayers, depth, dStart, dEnd)
				if !security.SpanInsidePlaceholder(rStart, rEnd, pSpans) {
					spans = append(spans, byteSpan{start: rStart, end: rEnd})
				}
				pos = dStart + 1
			}
		}
		if len(editLayers) >= security.MaxJSONEscapeDecodeDepth || bytes.IndexByte(curr, '\\') < 0 {
			break
		}
		next, nextEdits := decodeJSONEscapeLayer(curr)
		if len(nextEdits) == 0 || len(next) >= len(curr) {
			break
		}
		curr, edits = next, nextEdits
	}
	if len(spans) == 0 {
		return raw
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := spans[:0]
	for _, sp := range spans {
		if len(merged) == 0 || sp.start > merged[len(merged)-1].end {
			merged = append(merged, sp)
		} else if sp.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = sp.end
		}
	}
	out := make([]byte, 0, len(raw))
	cursor := 0
	for _, sp := range merged {
		out = append(out, raw[cursor:sp.start]...)
		out = append(out, "[REDACTED]"...)
		cursor = sp.end
	}
	out = append(out, raw[cursor:]...)
	return out
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var val uint16
	for _, c := range b {
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			val |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			val |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return val, true
}

// FormatSummary parses raw subagent output through the engine's active AgentDriver
// and renders a concise human- and agent-readable summary.
func (e *Engine) FormatSummary(raw []byte) string {
	if e == nil {
		return FormatSubagentSummary(raw)
	}
	//Why: Parse raw first so multi-layer JSON escapes (e.g. \\u005f) are decoded
	// before redaction; redactParsedOutput uses idempotent redaction so existing
	// "[REDACTED]" placeholders from streamRedactor are preserved intact.
	parsed := e.redactParsedOutput(e.activeDriver().ParseOutput(raw))
	return FormatParsedSummary(parsed)
}

func (e *Engine) driverBuildOptions(workDir string) DriverBuildOptions {
	return DriverBuildOptions{
		DefaultProvider: e.cfg.LLMProvider,
		DefaultModel:    e.cfg.Model,
		ReviewProvider:  e.cfg.ReviewLLMProvider,
		ReviewModel:     e.cfg.ReviewModel,
		SessionDir:      e.dispatchSessionDir(workDir),
	}
}

// BuildPiArgs constructs the non-interactive driver flag list for req.
// Retained for backward compatibility; delegates to the engine's active AgentDriver.
func (e *Engine) BuildPiArgs(req RunRequest) ([]string, error) {
	return e.activeDriver().BuildArgs(req, e.driverBuildOptions(req.WorkDir))
}

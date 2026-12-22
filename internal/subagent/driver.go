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
func FormatParsedSummary(parsed ParsedOutput) string {
	if parsed.SessionID == "" && parsed.StopReason == "" && len(parsed.ToolCalls) == 0 && parsed.ErrorMessage == "" && parsed.FinalText == "" {
		return ""
	}
	var b strings.Builder
	if parsed.SessionID != "" {
		b.WriteString("Session ID: ")
		b.WriteString(parsed.SessionID)
		b.WriteString("\n")
	}
	if parsed.StopReason != "" {
		b.WriteString("Stop Reason: ")
		b.WriteString(parsed.StopReason)
		b.WriteString("\n")
	}
	if len(parsed.ToolCalls) > 0 {
		seen := make(map[string]struct{}, len(parsed.ToolCalls))
		unique := make([]string, 0, len(parsed.ToolCalls))
		for _, tc := range parsed.ToolCalls {
			if _, ok := seen[tc]; !ok {
				seen[tc] = struct{}{}
				unique = append(unique, tc)
			}
		}
		b.WriteString("Tool Calls: ")
		b.WriteString(strings.Join(unique, ", "))
		b.WriteString("\n")
	}
	if parsed.ErrorMessage != "" {
		b.WriteString("Error: ")
		b.WriteString(parsed.ErrorMessage)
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
// field so JSON-escaped secrets (e.g. \u005f) cannot survive post-parse unescaping.
//Why: Raw stdout redaction runs before JSON decoding; re-redacting decoded fields
// closes the unicode-escape bypass in Engine.Run, /v1/review, and FormatSummary.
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

// redactJSONEscapedSecrets scrubs secrets encoded with JSON escape sequences
// (e.g. \u005f, surrogate pairs, \/, \\) by mapping decoded spans back to exact
// original byte ranges.
//Why: Byte-span replacement works on truncated 4 MiB lines, pretty-printed JSON,
// stderr log prefixes, and streaming buffers without json.Unmarshal/Marshal, so
// integer precision (>2^53), key order, and duplicate keys are preserved verbatim.
func redactJSONEscapedSecrets(raw []byte, secrets []string) []byte {
	if len(raw) == 0 || len(secrets) == 0 || bytes.IndexByte(raw, '\\') < 0 {
		return raw
	}
	decoded := make([]byte, 0, len(raw))
	origStart := make([]int, 0, len(raw))
	origEnd := make([]int, 0, len(raw))

	for i := 0; i < len(raw); {
		if raw[i] == '\\' && i+1 < len(raw) {
			switch raw[i+1] {
			case 'u':
				if i+6 <= len(raw) {
					if v1, ok := parseHex4(raw[i+2 : i+6]); ok {
						r := rune(v1)
						adv := 6
						if utf16.IsSurrogate(r) && i+12 <= len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
							if v2, ok2 := parseHex4(raw[i+8 : i+12]); ok2 {
								r = utf16.DecodeRune(r, rune(v2))
								adv = 12
							}
						}
						var buf [utf8.UTFMax]byte
						n := utf8.EncodeRune(buf[:], r)
						for k := 0; k < n; k++ {
							decoded = append(decoded, buf[k])
							origStart = append(origStart, i)
							origEnd = append(origEnd, i+adv)
						}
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
				decoded = append(decoded, b)
				origStart = append(origStart, i)
				origEnd = append(origEnd, i+2)
				i += 2
				continue
			}
		}
		decoded = append(decoded, raw[i])
		origStart = append(origStart, i)
		origEnd = append(origEnd, i+1)
		i++
	}

	type byteSpan struct {
		start int
		end   int
	}
	var spans []byteSpan
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		needle := []byte(secret)
		pos := 0
		for pos <= len(decoded)-len(needle) {
			idx := bytes.Index(decoded[pos:], needle)
			if idx < 0 {
				break
			}
			dStart := pos + idx
			dEnd := dStart + len(needle)
			spans = append(spans, byteSpan{start: origStart[dStart], end: origEnd[dEnd-1]})
			pos = dEnd
		}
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
	parsed := e.redactParsedOutput(e.activeDriver().ParseOutput(raw))
	return e.RedactString(FormatParsedSummary(parsed))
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

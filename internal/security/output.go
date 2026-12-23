package security

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

var (
	ansiCSIRegex = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOSCRegex = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
)

// OutputProcessor handles environment redaction and bounded output truncation with log persistence.
type OutputProcessor struct {
	logDir           string
	maxInlineBytes   int
	redactKeys       []string
	exactRedactNames map[string]struct{}

	redactMu         sync.RWMutex
	redactValues     []string
	redactMaxValueLn int
}

// NewOutputProcessor creates an OutputProcessor.
func NewOutputProcessor(logDir string, maxInlineBytes int, redactKeys []string) *OutputProcessor {
	if maxInlineBytes <= 0 {
		maxInlineBytes = 32768
	}
	upperKeys := make([]string, 0, len(redactKeys))
	for _, k := range redactKeys {
		trimmed := strings.ToUpper(strings.TrimSpace(k))
		if trimmed != "" {
			upperKeys = append(upperKeys, trimmed)
		}
	}
	return &OutputProcessor{
		logDir:         strings.TrimSpace(logDir),
		maxInlineBytes: maxInlineBytes,
		redactKeys:     upperKeys,
		exactRedactNames: map[string]struct{}{
			"DOCKER_AUTH_CONFIG": {},
		},
	}
}

// AddExactRedactEnvNames registers exact environment variable names (case-insensitive)
// to strip in FilterEnv regardless of whether their names contain redactKeys keywords.
func (p *OutputProcessor) AddExactRedactEnvNames(names ...string) {
	if p == nil {
		return
	}
	p.redactMu.Lock()
	if p.exactRedactNames == nil {
		p.exactRedactNames = make(map[string]struct{}, len(names))
	}
	for _, name := range names {
		trimmed := strings.ToUpper(strings.TrimSpace(name))
		if trimmed != "" {
			p.exactRedactNames[trimmed] = struct{}{}
		}
	}
	p.redactMu.Unlock()
}

// AddRedactValues registers exact non-empty secret values to scrub
// from tool outputs and persisted task logs. It is safe for concurrent use.
func (p *OutputProcessor) AddRedactValues(values ...string) {
	if p == nil {
		return
	}
	added := false
	p.redactMu.Lock()
	if p.redactValues == nil {
		p.redactValues = make([]string, 0, len(values))
	}
	existing := make(map[string]struct{}, len(p.redactValues))
	for _, v := range p.redactValues {
		existing[v] = struct{}{}
	}
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := existing[value]; ok {
			continue
		}
		existing[value] = struct{}{}
		p.redactValues = append(p.redactValues, value)
		added = true
		if len(value) > p.redactMaxValueLn {
			p.redactMaxValueLn = len(value)
		}
	}
	if added {
		sort.Slice(p.redactValues, func(i, j int) bool {
			if len(p.redactValues[i]) != len(p.redactValues[j]) {
				return len(p.redactValues[i]) > len(p.redactValues[j])
			}
			return p.redactValues[i] < p.redactValues[j]
		})
	}
	p.redactMu.Unlock()
}

var redactedPlaceholder = []byte("[REDACTED]")

// MaxJSONEscapeDecodeDepth is the hard upper bound on iterative JSON-escape
// decoding passes used during secret redaction.
// Why: Capping decode passes at a small constant prevents O(N^2) CPU/allocation
// DoS from linear-size \u005c chains (where each pass shrinks length by only 5
// bytes) while keeping the decoder coupled to JSONEscapeStreamOverlapFactor.
const MaxJSONEscapeDecodeDepth = 4

// JSONEscapeStreamOverlapFactor is the per-byte expansion multiplier used by
// streaming redactors to size their cross-chunk overlap buffer for multi-layer
// JSON-escaped secrets.
// Why: An overlap window must cover the maximum expansion across the supported
// backslash-doubled and \u005c-chain families within MaxJSONEscapeDecodeDepth
// (k=4). Backslash-doubled \uXXXX escaping expands each ASCII byte to 2^(k-1)+5
// bytes (k=4: 13), while \u005c-chain escaping expands each byte to 5k+1 bytes
// (k=3: 16, k=4: 21) and is fully decoded by the depth-4 cap. Retaining
// max(2^(k-1)+5, 5k+1) (= 21 at k=4) protects both forms across chunk boundaries;
// rare recursive \u00XX-of-escape-syntax encodings (theoretical
// 6^k = 1296x at k=4) are intentionally excluded from the streaming-overlap
// guarantee to avoid excessive streaming holdback.
const JSONEscapeStreamOverlapFactor = max((1<<(MaxJSONEscapeDecodeDepth-1))+5, 5*MaxJSONEscapeDecodeDepth+1)

// FindRedactedPlaceholderSpans returns non-overlapping [start, end) byte intervals
// of existing literal "[REDACTED]" markers in raw (nil when absent).
func FindRedactedPlaceholderSpans(raw []byte) [][2]int {
	first := bytes.Index(raw, redactedPlaceholder)
	if first < 0 {
		return nil
	}
	var spans [][2]int
	for pos := first; pos <= len(raw)-len(redactedPlaceholder); {
		idx := bytes.Index(raw[pos:], redactedPlaceholder)
		if idx < 0 {
			break
		}
		start := pos + idx
		end := start + len(redactedPlaceholder)
		spans = append(spans, [2]int{start, end})
		pos = end
	}
	return spans
}

// SpanInsidePlaceholder reports whether [start, end) is strictly contained within
// an existing "[REDACTED]" marker so repeated redaction passes stay idempotent.
// Precondition: pSpans must be sorted in ascending order and non-overlapping
// (as returned by FindRedactedPlaceholderSpans); unsorted input is undefined.
// Why: Relying on the sorted non-overlapping precondition from FindRedactedPlaceholderSpans,
// binary search keeps lookup O(log P) and prevents quadratic CPU amplification on
// large buffers containing many "[REDACTED]" markers with short secrets like "RED".
func SpanInsidePlaceholder(start, end int, pSpans [][2]int) bool {
	if len(pSpans) == 0 {
		return false
	}
	idx := sort.Search(len(pSpans), func(i int) bool {
		return pSpans[i][1] > start
	})
	return idx < len(pSpans) && pSpans[idx][0] <= start && end <= pSpans[idx][1]
}

// RedactValues replaces all occurrences of non-empty secret values in raw with [REDACTED]
// in a single left-to-right pass over the original input, selecting the longest match at
// each position and preserving existing [REDACTED] placeholders idempotently.
func RedactValues(raw []byte, values []string) []byte {
	if len(raw) == 0 || len(values) == 0 {
		return raw
	}
	//Why: Filter to needles that actually appear in raw so the common no-match path
	// allocates nothing, and scan original raw bytes once left-to-right so short or
	// placeholder-substring secrets (e.g. "RED", "ACT", "ED") cannot rewrite or amplify
	// previously emitted "[REDACTED]" markers.
	type needlePos struct {
		needle []byte
		next   int
	}
	var matched []needlePos
	for _, secret := range values {
		if secret == "" {
			continue
		}
		needle := []byte(secret)
		if idx := bytes.Index(raw, needle); idx >= 0 {
			matched = append(matched, needlePos{needle: needle, next: idx})
		}
	}
	if len(matched) == 0 {
		return raw
	}

	pSpans := FindRedactedPlaceholderSpans(raw)
	out := make([]byte, 0, len(raw))
	pos := 0
	for {
		bestIdx := -1
		bestLen := 0
		for i := range matched {
			if matched[i].next < 0 {
				continue
			}
			//Why: Skip matches contained inside existing "[REDACTED]" markers so
			// multi-stage redaction (streamRedactor -> FormatSummary -> bg_watch)
			// stays idempotent even for placeholder-substring secrets like "RED".
			for matched[i].next >= 0 && (matched[i].next < pos || SpanInsidePlaceholder(matched[i].next, matched[i].next+len(matched[i].needle), pSpans)) {
				searchFrom := pos
				if matched[i].next >= searchFrom {
					searchFrom = matched[i].next + 1
				}
				if searchFrom > len(raw)-len(matched[i].needle) {
					matched[i].next = -1
					break
				}
				if rel := bytes.Index(raw[searchFrom:], matched[i].needle); rel >= 0 {
					matched[i].next = searchFrom + rel
				} else {
					matched[i].next = -1
				}
			}
			if matched[i].next < 0 {
				continue
			}
			idx := matched[i].next
			nLen := len(matched[i].needle)
			if bestIdx < 0 || idx < bestIdx || (idx == bestIdx && nLen > bestLen) {
				bestIdx = idx
				bestLen = nLen
			}
		}
		if bestIdx < 0 {
			if pos == 0 {
				return raw
			}
			out = append(out, raw[pos:]...)
			return out
		}
		//Why: Coalesce overlapping and self-overlapping secret matches (e.g.
		// "abc"+"cde" in "abcde", or "aaa" in "aaaaa") so advancing past the
		// first match never leaks trailing secret bytes.
		spanStart := bestIdx
		spanEnd := bestIdx + bestLen
		for {
			extended := false
			for i := range matched {
				nLen := len(matched[i].needle)
				for matched[i].next >= 0 && matched[i].next < spanEnd {
					if !SpanInsidePlaceholder(matched[i].next, matched[i].next+nLen, pSpans) && matched[i].next+nLen > spanEnd {
						spanEnd = matched[i].next + nLen
						extended = true
					}
					searchFrom := matched[i].next + 1
					if minOverlap := spanEnd - nLen + 1; minOverlap > searchFrom {
						searchFrom = minOverlap
					}
					if searchFrom > len(raw)-nLen {
						matched[i].next = -1
						break
					}
					if rel := bytes.Index(raw[searchFrom:], matched[i].needle); rel >= 0 {
						matched[i].next = searchFrom + rel
					} else {
						matched[i].next = -1
					}
				}
			}
			if !extended {
				break
			}
		}
		out = append(out, raw[pos:spanStart]...)
		out = append(out, redactedPlaceholder...)
		pos = spanEnd
	}
}

// RedactSecrets replaces all registered secret values in raw with [REDACTED].
func (p *OutputProcessor) RedactSecrets(raw []byte) []byte {
	if p == nil || len(raw) == 0 {
		return raw
	}
	p.redactMu.RLock()
	if len(p.redactValues) == 0 {
		p.redactMu.RUnlock()
		return raw
	}
	values := append([]string(nil), p.redactValues...)
	p.redactMu.RUnlock()

	return RedactValues(raw, values)
}

// MaxRedactValueLen returns the longest registered secret value length in bytes.
func (p *OutputProcessor) MaxRedactValueLen() int {
	if p == nil {
		return 0
	}
	p.redactMu.RLock()
	defer p.redactMu.RUnlock()
	return p.redactMaxValueLn
}

// CleanTerminalOutput strips ANSI CSI/OSC escape sequences, collapses carriage-return ('\r')
// progress overwrite frames (such as git clone/fetch progress bars), and drops stray C0/DEL
// control characters (keeping '\n', '\r', and '\t') so LLM tool responses stay compact and
// free of terminal control bytes.
// Persistent log files on disk remain raw and unmodified.
func CleanTerminalOutput(raw string) string {
	if raw == "" {
		return ""
	}
	cleaned := ansiOSCRegex.ReplaceAllString(raw, "")
	cleaned = ansiCSIRegex.ReplaceAllString(cleaned, "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")

	if strings.ContainsRune(cleaned, '\r') {
		lines := strings.Split(cleaned, "\n")
		for i, line := range lines {
			if !strings.ContainsRune(line, '\r') {
				continue
			}
			frames := strings.Split(line, "\r")
			lastNonEmpty := ""
			for _, frame := range frames {
				if frame != "" {
					lastNonEmpty = frame
				}
			}
			lines[i] = lastNonEmpty
		}
		cleaned = strings.Join(lines, "\n")
	}

	return stripControlCharacters(cleaned)
}

// stripControlCharacters removes C0 control characters (including a bare ESC that survived
// the ANSI regexes) and DEL (0x7f) while preserving newline, carriage return, and tab.
func stripControlCharacters(s string) string {
	hasControl := false
	for i := 0; i < len(s); i++ {
		if isDroppedControlByte(s[i]) {
			hasControl = true
			break
		}
	}
	if !hasControl {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if isDroppedControlByte(s[i]) {
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isDroppedControlByte(c byte) bool {
	if c == '\n' || c == '\r' || c == '\t' {
		return false
	}
	return c < 0x20 || c == 0x7f
}

// FilterEnv removes environment variables whose names match any configured sensitive keyword.
func (p *OutputProcessor) FilterEnv(env []string) []string {
	filtered := make([]string, 0, len(env))
	for _, entry := range env {
		eqIdx := strings.IndexByte(entry, '=')
		if eqIdx <= 0 {
			continue
		}
		name := strings.ToUpper(entry[:eqIdx])
		if p.isSensitiveKey(name) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func (p *OutputProcessor) isSensitiveKey(upperName string) bool {
	p.redactMu.RLock()
	_, exact := p.exactRedactNames[upperName]
	p.redactMu.RUnlock()
	if exact {
		return true
	}
	for _, kw := range p.redactKeys {
		if strings.Contains(upperName, kw) {
			return true
		}
	}
	return false
}

// Process returns inline output bounded by maxInlineBytes. When output exceeds the limit,
// the full output is written to logDir (if configured) and a head+tail summary is returned.
func (p *OutputProcessor) Process(taskID string, raw []byte) (inline string, truncated bool, logPath string, err error) {
	raw = p.RedactSecrets(raw)
	if len(raw) <= p.maxInlineBytes {
		return string(raw), false, "", nil
	}

	if p.logDir != "" {
		safeID := sanitizeFilename(taskID)
		fullPath, writeErr := writeTaskLogFileAtomic(p.logDir, safeID+".log", raw)
		if writeErr != nil {
			return "", true, "", writeErr
		}
		logPath = fullPath
	}

	headLen := p.maxInlineBytes / 2
	tailLen := p.maxInlineBytes - headLen
	if headLen+tailLen > len(raw) {
		return string(raw), false, logPath, nil
	}
	tailStart := len(raw) - tailLen
	// Never split a multi-byte UTF-8 rune at either truncation boundary.
	for headLen > 0 && !utf8.RuneStart(raw[headLen]) {
		headLen--
	}
	for tailStart < len(raw) && !utf8.RuneStart(raw[tailStart]) {
		tailStart++
	}
	if tailStart < headLen {
		tailStart = headLen
	}
	omitted := tailStart - headLen
	var marker string
	if logPath != "" {
		marker = fmt.Sprintf("\n... [%d bytes truncated; full log: %s (full log persisted on server; narrow command output if needed)] ...\n", omitted, logPath)
	} else {
		marker = fmt.Sprintf("\n... [%d bytes truncated; inline output limit reached and no task log was persisted; narrow command output or raise execution.max_inline_output_bytes] ...\n", omitted)
	}
	return string(raw[:headLen]) + marker + string(raw[tailStart:]), true, logPath, nil
}

// OpenTaskLog creates and opens a 0600 log file inside logDir for streaming full task output.
func (p *OutputProcessor) OpenTaskLog(taskID string) (*os.File, string, error) {
	if p.logDir == "" {
		return nil, "", nil
	}
	safeID := sanitizeFilename(taskID)
	return openTaskLogFileNoFollow(p.logDir, safeID+".log")
}

// FormatSpilledLog builds a UTF-8-safe head+tail inline summary from an already-redacted
// full log file persisted on disk when streaming output exceeded the in-memory sync buffer.
func (p *OutputProcessor) FormatSpilledLog(logPath string, totalBytes int64) (string, bool, error) {
	f, err := OpenTaskLogReadOnly(logPath)
	if err != nil {
		return "", true, fmt.Errorf("open spilled task log %q: %w", logPath, err)
	}
	defer func() { _ = f.Close() }()

	if totalBytes <= int64(p.maxInlineBytes) {
		data, readErr := io.ReadAll(f)
		if readErr != nil {
			return "", false, fmt.Errorf("read spilled task log %q: %w", logPath, readErr)
		}
		return string(data), false, nil
	}

	headLen := p.maxInlineBytes / 2
	tailLen := p.maxInlineBytes - headLen
	head := make([]byte, headLen)
	nHead, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", true, fmt.Errorf("read spilled task log head %q: %w", logPath, err)
	}
	head = head[:nHead]
	// Trim only an incomplete trailing UTF-8 sequence at the head boundary
	// so invalid/binary bytes earlier in head do not discard valid content after them.
	head = trimIncompleteTrailingUTF8(head)

	tailOffset := totalBytes - int64(tailLen)
	if tailOffset < int64(len(head)) {
		tailOffset = int64(len(head))
	}
	if _, err := f.Seek(tailOffset, io.SeekStart); err != nil {
		return "", true, fmt.Errorf("seek spilled task log tail %q: %w", logPath, err)
	}
	tail, err := io.ReadAll(io.LimitReader(f, int64(tailLen)))
	if err != nil {
		return "", true, fmt.Errorf("read spilled task log tail %q: %w", logPath, err)
	}
	// Advance past any partial leading UTF-8 continuation bytes.
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	omitted := totalBytes - int64(len(head)) - int64(len(tail))
	if omitted < 0 {
		omitted = 0
	}
	marker := fmt.Sprintf("\n... [%d bytes truncated; full log: %s (full log persisted on server; narrow command output if needed)] ...\n", omitted, logPath)
	return string(head) + marker + string(tail), true, nil
}

// LogDir returns the configured log persistence directory.
func (p *OutputProcessor) LogDir() string {
	return p.logDir
}

func sanitizeFilename(name string) string {
	if name == "" {
		return "task"
	}
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func trimIncompleteTrailingUTF8(b []byte) []byte {
	n := len(b)
	if n == 0 {
		return b
	}
	limit := n - utf8.UTFMax
	if limit < 0 {
		limit = 0
	}
	for i := n - 1; i >= limit; i-- {
		// Skip UTF-8 continuation bytes (10xxxxxx).
		if b[i]&0xC0 == 0x80 {
			continue
		}
		// ASCII byte terminates any prior sequence cleanly.
		if b[i] < 0x80 {
			return b
		}
		if !utf8.FullRune(b[i:]) {
			return b[:i]
		}
		return b
	}
	return b
}

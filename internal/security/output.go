package security

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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
		logDir:           strings.TrimSpace(logDir),
		maxInlineBytes:   maxInlineBytes,
		redactKeys:       upperKeys,
		exactRedactNames: make(map[string]struct{}),
	}
}

// AddExactRedactEnvNames registers exact environment variable names (case-insensitive)
// to strip in FilterEnv regardless of whether their names contain redactKeys keywords.
func (p *OutputProcessor) AddExactRedactEnvNames(names ...string) {
	if p == nil {
		return
	}
	if p.exactRedactNames == nil {
		p.exactRedactNames = make(map[string]struct{}, len(names))
	}
	for _, name := range names {
		trimmed := strings.ToUpper(strings.TrimSpace(name))
		if trimmed != "" {
			p.exactRedactNames[trimmed] = struct{}{}
		}
	}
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
	if _, ok := p.exactRedactNames[upperName]; ok {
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
	if len(raw) <= p.maxInlineBytes {
		return string(raw), false, "", nil
	}

	if p.logDir != "" {
		if mkErr := os.MkdirAll(p.logDir, 0o700); mkErr != nil {
			return "", true, "", fmt.Errorf("create task log dir: %w", mkErr)
		}
		safeID := sanitizeFilename(taskID)
		fullPath := filepath.Join(p.logDir, safeID+".log")
		if writeErr := os.WriteFile(fullPath, raw, 0o600); writeErr != nil {
			return "", true, "", fmt.Errorf("write task log %q: %w", fullPath, writeErr)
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
	marker := fmt.Sprintf("\n... [%d bytes truncated; full log: %s (full log persisted on server; narrow command output if needed)] ...\n", omitted, logPath)
	return string(raw[:headLen]) + marker + string(raw[tailStart:]), true, logPath, nil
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

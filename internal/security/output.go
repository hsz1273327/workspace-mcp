package security

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// OutputProcessor handles environment redaction and bounded output truncation with log persistence.
type OutputProcessor struct {
	logDir         string
	maxInlineBytes int
	redactKeys     []string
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
	}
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
	omitted := len(raw) - headLen - tailLen
	marker := fmt.Sprintf("\n... [%d bytes truncated; full log: %s] ...\n", omitted, logPath)
	return string(raw[:headLen]) + marker + string(raw[len(raw)-tailLen:]), true, logPath, nil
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

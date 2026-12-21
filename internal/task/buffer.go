package task

import (
	"os"
	"sync"
)

// lockedBuffer is a thread-safe bounded sliding-window buffer that optionally tees
// all output to a persistent log file so long-running tasks cannot OOM the server.
const defaultRedactOverlapBytes = 256

// streamRedactor performs overlap-aware redaction across arbitrary Write chunk
// boundaries by retaining a tail of maxLen-1 bytes until more output arrives or Flush is called.
type streamRedactor struct {
	redact  func([]byte) []byte
	maxLen  int
	pending []byte
}

func newStreamRedactor(redact func([]byte) []byte, maxLen int) *streamRedactor {
	if redact == nil {
		return nil
	}
	if maxLen <= 0 {
		maxLen = defaultRedactOverlapBytes
	}
	return &streamRedactor{redact: redact, maxLen: maxLen}
}

func (r *streamRedactor) write(p []byte, emit func([]byte)) {
	if r == nil {
		if len(p) > 0 {
			emit(p)
		}
		return
	}
	if len(p) > 0 {
		r.pending = append(r.pending, p...)
	}
	r.drain(emit, false)
}

func (r *streamRedactor) flush(emit func([]byte)) {
	if r == nil {
		return
	}
	r.drain(emit, true)
}

func (r *streamRedactor) drain(emit func([]byte), final bool) {
	if len(r.pending) == 0 {
		return
	}
	redacted := r.redact(r.pending)
	if final || r.maxLen <= 1 {
		if len(redacted) > 0 {
			emit(redacted)
		}
		r.pending = nil
		return
	}
	keep := r.maxLen - 1
	if len(redacted) <= keep {
		r.pending = append(r.pending[:0], redacted...)
		return
	}
	emitLen := len(redacted) - keep
	tail := append([]byte(nil), redacted[emitLen:]...)
	if emitLen > 0 {
		emit(redacted[:emitLen])
	}
	r.pending = tail
}

type lockedBuffer struct {
	mu          sync.Mutex
	data        []byte
	baseOffset  int64
	maxBytes    int
	logFile     *os.File
	ownsLogFile bool
	spilledPath string
	onSpill     func() (*os.File, string, error)
	redactor    *streamRedactor
}

func newLockedBuffer(maxBytes int, logFile *os.File) *lockedBuffer {
	return &lockedBuffer{
		maxBytes: maxBytes,
		logFile:  logFile,
	}
}

func newLockedBufferWithRedactor(maxBytes int, logFile *os.File, redact func([]byte) []byte, maxSecretLen ...int) *lockedBuffer {
	buf := &lockedBuffer{
		maxBytes: maxBytes,
		logFile:  logFile,
	}
	if redact != nil {
		if len(maxSecretLen) == 0 {
			buf.redactor = newStreamRedactor(redact, defaultRedactOverlapBytes)
		} else if maxSecretLen[0] > 0 {
			buf.redactor = newStreamRedactor(redact, maxSecretLen[0])
		}
	}
	return buf
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.redactor != nil {
		b.redactor.write(p, b.appendLocked)
		return origLen, nil
	}
	b.appendLocked(p)
	return origLen, nil
}

func (b *lockedBuffer) Flush() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.redactor != nil {
		b.redactor.flush(b.appendLocked)
	}
}

// Close flushes any pending redaction tail and closes any internally spilled logFile.
// Externally provided logFiles remain the caller's responsibility.
func (b *lockedBuffer) Close() error {
	b.Flush()
	b.mu.Lock()
	var closeErr error
	if b.ownsLogFile && b.logFile != nil {
		closeErr = b.logFile.Close()
		b.logFile = nil
		b.ownsLogFile = false
	}
	b.mu.Unlock()
	return closeErr
}

func (b *lockedBuffer) SpilledPath() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spilledPath
}

func (b *lockedBuffer) appendLocked(p []byte) {
	if len(p) == 0 {
		return
	}
	if b.logFile == nil && b.onSpill != nil && b.maxBytes > 0 && len(b.data)+len(p) > b.maxBytes {
		spillFn := b.onSpill
		b.onSpill = nil
		if f, path, err := spillFn(); err == nil && f != nil {
			b.logFile = f
			b.ownsLogFile = true
			b.spilledPath = path
			if len(b.data) > 0 {
				_, _ = b.logFile.Write(b.data)
			}
		}
	}
	if b.logFile != nil {
		_, _ = b.logFile.Write(p)
	}
	if b.maxBytes <= 0 {
		b.data = append(b.data, p...)
		return
	}
	if len(p) >= b.maxBytes {
		b.baseOffset += int64(len(b.data)) + int64(len(p)-b.maxBytes)
		b.data = append(b.data[:0], p[len(p)-b.maxBytes:]...)
		return
	}
	b.data = append(b.data, p...)
	if len(b.data) > b.maxBytes {
		excess := len(b.data) - b.maxBytes
		b.baseOffset += int64(excess)
		copy(b.data, b.data[excess:])
		b.data = b.data[:b.maxBytes]
	}
}

func (b *lockedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.baseOffset > 0
}

func (b *lockedBuffer) TotalLen() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.baseOffset + int64(len(b.data))
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, len(b.data))
	copy(out, b.data)
	return out
}

func (b *lockedBuffer) Tail(maxBytes int) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if maxBytes <= 0 || len(b.data) <= maxBytes {
		out := make([]byte, len(b.data))
		copy(out, b.data)
		return out
	}
	tail := b.data[len(b.data)-maxBytes:]
	out := make([]byte, len(tail))
	copy(out, tail)
	return out
}

func (b *lockedBuffer) TailWithTotal(maxBytes int) ([]byte, int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := b.baseOffset + int64(len(b.data))
	if maxBytes <= 0 || len(b.data) <= maxBytes {
		out := make([]byte, len(b.data))
		copy(out, b.data)
		return out, total, total > int64(len(out))
	}
	tail := b.data[len(b.data)-maxBytes:]
	out := make([]byte, len(tail))
	copy(out, tail)
	return out, total, total > int64(len(out))
}

func (b *lockedBuffer) Slice(offset int64, maxBytes int) ([]byte, int64, bool) {
	cp, nextOffset, _, truncated := b.SliceWithTotal(offset, maxBytes)
	return cp, nextOffset, truncated
}

func (b *lockedBuffer) SliceWithTotal(offset int64, maxBytes int) ([]byte, int64, int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := b.baseOffset + int64(len(b.data))
	truncated := false
	if offset < b.baseOffset {
		offset = b.baseOffset
		truncated = true
	}
	if offset >= total {
		return nil, total, total, truncated
	}
	rel := int(offset - b.baseOffset)
	avail := b.data[rel:]
	if maxBytes > 0 && len(avail) > maxBytes {
		avail = avail[:maxBytes]
		truncated = true
	}
	cp := make([]byte, len(avail))
	copy(cp, avail)
	return cp, offset + int64(len(cp)), total, truncated
}

func (m *Manager) newSyncOutputBuffer(taskID string, creds *ControlCredentials) *lockedBuffer {
	return m.newSyncOutputBufferWithLimit(taskID, creds, maxSyncMemoryBytes)
}

func (m *Manager) newSyncOutputBufferWithLimit(taskID string, creds *ControlCredentials, maxBytes int) *lockedBuffer {
	overlap := defaultRedactOverlapBytes
	if m.output != nil {
		if outLen := m.output.MaxRedactValueLen(); outLen > overlap {
			overlap = outLen
		}
	}
	var redactFn func([]byte) []byte
	if creds != nil {
		if credsLen := creds.RedactMaxLen(); credsLen > overlap {
			overlap = credsLen
		}
		redactFn = func(b []byte) []byte {
			return m.output.RedactSecrets(creds.RedactSecrets(b))
		}
	} else if m.output != nil {
		redactFn = m.output.RedactSecrets
	}
	buf := newLockedBufferWithRedactor(maxBytes, nil, redactFn, overlap)
	if m.output != nil && m.output.LogDir() != "" {
		buf.onSpill = func() (*os.File, string, error) {
			f, path, err := m.output.OpenTaskLog(taskID)
			if err != nil {
				return nil, "", err
			}
			m.mu.Lock()
			if m.activeSyncLogs == nil {
				m.activeSyncLogs = make(map[string]struct{})
			}
			m.activeSyncLogs[path] = struct{}{}
			m.mu.Unlock()
			return f, path, nil
		}
	}
	return buf
}

func (m *Manager) finalizeSyncOutput(taskID string, buf *lockedBuffer) (inline string, truncated bool, logPath string, err error) {
	_ = buf.Close()
	if spilled := buf.SpilledPath(); spilled != "" {
		defer func() {
			m.mu.Lock()
			delete(m.activeSyncLogs, spilled)
			m.mu.Unlock()
		}()
		inline, truncated, err = m.output.FormatSpilledLog(spilled, buf.TotalLen())
		return inline, truncated, spilled, err
	}
	return m.output.Process(taskID, buf.Bytes())
}

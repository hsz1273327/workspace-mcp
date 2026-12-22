package task

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	maxRetainedSpilledLogs     = 256
	maxReadLogOutputBytes      = 256 * 1024
	maxReadLogPatternLen       = 512
	defaultReadLogContextLines = 3
	maxReadLogContextLines     = 20
	defaultReadLogMatches      = 50
	maxReadLogMatches          = 200
	maxReadLogLineBytes        = 2 * 1024 * 1024
)

var safeTaskLogIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// spilledLogEntry records project ownership and path for a spilled sync log (cli-* / sync-*).
type spilledLogEntry struct {
	ID        string
	Project   string
	LogPath   string
	CreatedAt time.Time
}

// ReadLogOptions configures bg_task(action="read_log").
type ReadLogOptions struct {
	Offset       int64
	MaxBytes     int
	TailBytes    int
	Pattern      string
	ContextLines *int
	MaxMatches   *int
	RawOutput    bool
	Authorize    func(project string) error
}

// LogSearchMatch captures one regex hit with surrounding context lines.
type LogSearchMatch struct {
	Line    int      `json:"line"`
	Snippet string   `json:"snippet"`
	Context []string `json:"context,omitempty"`
}

// ReadLogResult is returned by Manager.ReadLog.
type ReadLogResult struct {
	ID         string           `json:"id"`
	Project    string           `json:"project"`
	Source     string           `json:"source"` // "bg_task" | "spilled_sync"
	Mode       string           `json:"mode"`   // "offset" | "tail" | "search"
	Output     string           `json:"output,omitempty"`
	NextOffset int64            `json:"next_offset,omitempty"`
	TotalBytes int64            `json:"total_bytes"`
	Truncated  bool             `json:"truncated"`
	Pattern    string           `json:"pattern,omitempty"`
	MatchCount int              `json:"match_count,omitempty"`
	Matches    []LogSearchMatch `json:"matches,omitempty"`
}

func (m *Manager) registerSpilledLog(id, project, logPath string) {
	if id == "" || logPath == "" || !safeTaskLogIDRe.MatchString(id) {
		return
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.spilledLogs == nil {
		m.spilledLogs = make(map[string]spilledLogEntry)
	}
	if _, exists := m.spilledLogs[id]; !exists {
		m.spilledLogOrder = append(m.spilledLogOrder, id)
	}
	m.spilledLogs[id] = spilledLogEntry{
		ID:        id,
		Project:   project,
		LogPath:   logPath,
		CreatedAt: now,
	}
	//Why: Bound in-memory spilled sync log metadata so long-running servers cannot grow
	// unbounded even when TaskLogRetention is large or disabled.
	for len(m.spilledLogOrder) > maxRetainedSpilledLogs {
		oldest := m.spilledLogOrder[0]
		m.spilledLogOrder = m.spilledLogOrder[1:]
		delete(m.spilledLogs, oldest)
	}
}

func (m *Manager) pruneSpilledLogsByPathLocked(removedPaths map[string]struct{}, cutoff time.Time) {
	if len(m.spilledLogs) == 0 {
		return
	}
	kept := m.spilledLogOrder[:0]
	for _, id := range m.spilledLogOrder {
		entry, ok := m.spilledLogs[id]
		if !ok {
			continue
		}
		_, wasRemoved := removedPaths[entry.LogPath]
		if wasRemoved || (!cutoff.IsZero() && entry.CreatedAt.Before(cutoff)) {
			delete(m.spilledLogs, id)
			continue
		}
		kept = append(kept, id)
	}
	m.spilledLogOrder = kept
}

func spilledLogID(taskID, logPath string) string {
	if logPath == "" {
		return ""
	}
	if taskID != "" && safeTaskLogIDRe.MatchString(taskID) {
		return taskID
	}
	base := strings.TrimSuffix(filepath.Base(logPath), ".log")
	if safeTaskLogIDRe.MatchString(base) {
		return base
	}
	return ""
}

// ReadLog reads, tails, or regex-searches a background task log or spilled sync log
// with strict ID validation, project-scoped RBAC, and symlink-safe file I/O.
func (m *Manager) ReadLog(id string, opts ReadLogOptions) (*ReadLogResult, error) {
	id = strings.TrimSpace(id)
	if !safeTaskLogIDRe.MatchString(id) {
		return nil, fmt.Errorf("invalid log id %q", id)
	}
	cfg, err := normalizeReadLogOptions(opts)
	if err != nil {
		return nil, err
	}

	target, err := m.resolveLogTarget(id, opts.Authorize)
	if err != nil {
		return nil, err
	}

	res := &ReadLogResult{
		ID:      id,
		Project: target.project,
		Source:  target.source,
		Mode:    cfg.mode,
	}

	if target.logPath != "" {
		//Why: Open strictly via OpenTaskLogReadOnly (pinned dirfd + O_NOFOLLOW|O_NONBLOCK
		// + regular-file check) so symlink swaps or FIFOs in task_log_dir cannot escape or block.
		f, openErr := security.OpenTaskLogReadOnly(target.logPath)
		if openErr != nil {
			return nil, fmt.Errorf("open task log %q: %w", id, openErr)
		}
		defer func() { _ = f.Close() }()
		fi, statErr := f.Stat()
		if statErr != nil {
			return nil, fmt.Errorf("stat task log %q: %w", id, statErr)
		}
		return readLogFromFile(f, fi.Size(), cfg, res)
	}

	if target.memBuf != nil {
		raw := target.memBuf.Bytes()
		return readLogFromReader(bytes.NewReader(raw), int64(len(raw)), cfg, res)
	}
	return nil, fmt.Errorf("%w: %q has no readable log", ErrTaskNotFound, id)
}

type logReadConfig struct {
	mode         string
	offset       int64
	maxBytes     int
	tailBytes    int
	re           *regexp.Regexp
	pattern      string
	contextLines int
	maxMatches   int
	rawOutput    bool
}

type logTarget struct {
	project string
	source  string
	logPath string
	memBuf  *lockedBuffer
}

func (m *Manager) resolveLogTarget(id string, authorize func(project string) error) (logTarget, error) {
	m.mu.Lock()
	bt, isBG := m.tasks[id]
	spilled, isSpilled := m.spilledLogs[id]
	m.mu.Unlock()

	if isBG {
		bt.mu.Lock()
		proj := bt.info.Project
		logPath := bt.info.LogPath
		bt.mu.Unlock()
		if authorize != nil {
			if err := authorize(proj); err != nil {
				return logTarget{}, err
			}
		}
		return logTarget{project: proj, source: "bg_task", logPath: logPath, memBuf: bt.buf}, nil
	}
	if isSpilled {
		if authorize != nil {
			if err := authorize(spilled.Project); err != nil {
				return logTarget{}, err
			}
		}
		return logTarget{project: spilled.Project, source: "spilled_sync", logPath: spilled.LogPath}, nil
	}
	return logTarget{}, fmt.Errorf("%w: %q (call bg_task with action=\"list\" for background tasks, or pass a valid spilled log_id from a truncated command)", ErrTaskNotFound, id)
}

func normalizeReadLogOptions(opts ReadLogOptions) (logReadConfig, error) {
	if opts.Offset < 0 {
		return logReadConfig{}, errors.New("offset must be >= 0")
	}
	if opts.TailBytes < 0 {
		return logReadConfig{}, errors.New("tail_bytes must be >= 0")
	}
	if opts.Offset > 0 && opts.TailBytes > 0 {
		return logReadConfig{}, errors.New("offset and tail_bytes cannot both be > 0")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultBGPollMaxBytes
	}
	if maxBytes > maxReadLogOutputBytes {
		maxBytes = maxReadLogOutputBytes
	}
	pattern := opts.Pattern
	if pattern != "" {
		if opts.Offset > 0 || opts.TailBytes > 0 {
			return logReadConfig{}, errors.New("pattern cannot be combined with offset or tail_bytes")
		}
		if len(pattern) > maxReadLogPatternLen {
			return logReadConfig{}, fmt.Errorf("pattern length %d exceeds max %d", len(pattern), maxReadLogPatternLen)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return logReadConfig{}, fmt.Errorf("invalid regex pattern %q: %w", pattern, err)
		}
		ctxLines := defaultReadLogContextLines
		if opts.ContextLines != nil {
			if *opts.ContextLines < 0 {
				return logReadConfig{}, errors.New("context_lines must be >= 0")
			}
			ctxLines = *opts.ContextLines
		}
		if ctxLines > maxReadLogContextLines {
			ctxLines = maxReadLogContextLines
		}
		maxMatches := defaultReadLogMatches
		if opts.MaxMatches != nil {
			if *opts.MaxMatches < 0 {
				return logReadConfig{}, errors.New("max_matches must be >= 0")
			}
			if *opts.MaxMatches > 0 {
				maxMatches = *opts.MaxMatches
			}
		}
		if maxMatches > maxReadLogMatches {
			maxMatches = maxReadLogMatches
		}
		return logReadConfig{
			mode:         "search",
			maxBytes:     maxBytes,
			re:           re,
			pattern:      pattern,
			contextLines: ctxLines,
			maxMatches:   maxMatches,
			rawOutput:    opts.RawOutput,
		}, nil
	}
	mode := "offset"
	if opts.TailBytes > 0 {
		mode = "tail"
	}
	return logReadConfig{
		mode:      mode,
		offset:    opts.Offset,
		maxBytes:  maxBytes,
		tailBytes: opts.TailBytes,
		rawOutput: opts.RawOutput,
	}, nil
}

func readLogFromFile(f *os.File, size int64, cfg logReadConfig, res *ReadLogResult) (*ReadLogResult, error) {
	res.TotalBytes = size
	switch cfg.mode {
	case "tail":
		limit := cfg.tailBytes
		if limit > maxReadLogOutputBytes {
			limit = maxReadLogOutputBytes
		}
		start := size - int64(limit)
		if start < 0 {
			start = 0
		}
		buf := make([]byte, size-start)
		n, err := f.ReadAt(buf, start)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read tail of log %q: %w", res.ID, err)
		}
		res.Output = finalizeReadLogChunk(buf[:n], cfg.rawOutput)
		res.NextOffset = size
		res.Truncated = start > 0
		return res, nil
	case "search":
		return searchLogReader(f, cfg, res)
	default:
		if cfg.offset >= size {
			res.NextOffset = size
			res.Truncated = false
			return res, nil
		}
		toRead := int64(cfg.maxBytes)
		if cfg.offset+toRead > size {
			toRead = size - cfg.offset
		}
		buf := make([]byte, toRead)
		n, err := f.ReadAt(buf, cfg.offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read log %q at offset %d: %w", res.ID, cfg.offset, err)
		}
		res.Output = finalizeReadLogChunk(buf[:n], cfg.rawOutput)
		res.NextOffset = cfg.offset + int64(n)
		res.Truncated = res.NextOffset < size
		return res, nil
	}
}

func readLogFromReader(r *bytes.Reader, size int64, cfg logReadConfig, res *ReadLogResult) (*ReadLogResult, error) {
	res.TotalBytes = size
	switch cfg.mode {
	case "tail":
		limit := cfg.tailBytes
		if limit > maxReadLogOutputBytes {
			limit = maxReadLogOutputBytes
		}
		start := size - int64(limit)
		if start < 0 {
			start = 0
		}
		buf := make([]byte, size-start)
		n, _ := r.ReadAt(buf, start)
		res.Output = finalizeReadLogChunk(buf[:n], cfg.rawOutput)
		res.NextOffset = size
		res.Truncated = start > 0
		return res, nil
	case "search":
		return searchLogReader(r, cfg, res)
	default:
		if cfg.offset >= size {
			res.NextOffset = size
			return res, nil
		}
		toRead := int64(cfg.maxBytes)
		if cfg.offset+toRead > size {
			toRead = size - cfg.offset
		}
		buf := make([]byte, toRead)
		n, _ := r.ReadAt(buf, cfg.offset)
		res.Output = finalizeReadLogChunk(buf[:n], cfg.rawOutput)
		res.NextOffset = cfg.offset + int64(n)
		res.Truncated = res.NextOffset < size
		return res, nil
	}
}

func finalizeReadLogChunk(data []byte, rawOutput bool) string {
	if rawOutput {
		return string(data)
	}
	for len(data) > 0 && !utf8.RuneStart(data[0]) {
		data = data[1:]
	}
	return security.CleanTerminalOutput(string(data))
}

func searchLogReader(r io.Reader, cfg logReadConfig, res *ReadLogResult) (*ReadLogResult, error) {
	res.Pattern = cfg.pattern
	br := bufio.NewReaderSize(r, 64*1024)
	beforeBuf := make([]string, 0, cfg.contextLines)
	pendingAfter := -1
	usedBytes := 0
	lineNum := 0
	truncated := false

	for {
		lineBytes, lineTrunc, err := readBoundedLogLine(br, maxReadLogLineBytes)
		if len(lineBytes) == 0 && errors.Is(err, io.EOF) {
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("scan log %q: %w", res.ID, err)
		}
		lineNum++
		line := strings.TrimRight(string(lineBytes), "\r\n")
		if !cfg.rawOutput {
			line = security.CleanTerminalOutput(line)
		}
		if lineTrunc {
			line += " ... [line truncated]"
		}

		matched := cfg.re.MatchString(line)
		if matched {
			if len(res.Matches) >= cfg.maxMatches {
				truncated = true
				break
			}
			ctxLines := make([]string, 0, len(beforeBuf)+1)
			ctxLines = append(ctxLines, beforeBuf...)
			ctxLines = append(ctxLines, fmt.Sprintf("> %d: %s", lineNum, line))
			cost := len(line)
			for _, cl := range ctxLines {
				cost += len(cl) + 1
			}
			if usedBytes+cost > cfg.maxBytes && len(res.Matches) > 0 {
				truncated = true
				break
			}
			usedBytes += cost
			res.Matches = append(res.Matches, LogSearchMatch{
				Line:    lineNum,
				Snippet: line,
				Context: ctxLines,
			})
			pendingAfter = len(res.Matches) - 1
		} else if pendingAfter >= 0 {
			m := &res.Matches[pendingAfter]
			if len(m.Context)-len(beforeBuf)-1 < cfg.contextLines {
				entry := fmt.Sprintf("  %d: %s", lineNum, line)
				if usedBytes+len(entry) <= cfg.maxBytes {
					m.Context = append(m.Context, entry)
					usedBytes += len(entry) + 1
				} else {
					truncated = true
					pendingAfter = -1
				}
			} else {
				pendingAfter = -1
			}
		}

		if cfg.contextLines > 0 {
			formatted := fmt.Sprintf("  %d: %s", lineNum, line)
			if len(beforeBuf) >= cfg.contextLines {
				copy(beforeBuf, beforeBuf[1:])
				beforeBuf[len(beforeBuf)-1] = formatted
			} else {
				beforeBuf = append(beforeBuf, formatted)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}

	res.MatchCount = len(res.Matches)
	res.Truncated = truncated
	return res, nil
}

func readBoundedLogLine(br *bufio.Reader, limit int) ([]byte, bool, error) {
	var out []byte
	truncated := false
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if len(out) < limit {
				remain := limit - len(out)
				if len(frag) <= remain {
					out = append(out, frag...)
				} else {
					out = append(out, frag[:remain]...)
					truncated = true
				}
			} else {
				truncated = true
			}
		}
		if !isPrefix || err != nil {
			return out, truncated, err
		}
	}
}

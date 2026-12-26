package task

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// BGOutputMode selects how bg_task(action="wait") formats task output.
type BGOutputMode string

const (
	BGOutputModeDefault  BGOutputMode = ""
	BGOutputModeSummary  BGOutputMode = "summary"
	BGOutputModeRendered BGOutputMode = "rendered"

	defaultBGPollMaxBytes   = 32768
	maxSummaryScanBytes     = 32 * 1024 * 1024 // 32 MiB cap when streaming large JSONL logs
	summaryHeaderProbeBytes = 4096
	maxJSONLLineBytes       = 2 * 1024 * 1024 // 2 MiB per-line cap to prevent OOM on malformed lines
	//Why: Intentional in-flight live-polling resource bounds while a subagent/review task
	// is actively streaming; completed tasks reuse the full cached formatSummary output.
	maxSummaryToolCalls      = 64
	maxSummaryFinalTextBytes = 256 * 1024
)

// NormalizeBGOutputMode validates and normalizes a caller-supplied output_mode value.
//
// Why: Accept "rendered" as a documented alias for "summary" so callers using either
// term receive the same compact, noise-stripped representation.
func NormalizeBGOutputMode(raw string) (BGOutputMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "default":
		return BGOutputModeDefault, nil
	case "summary", "rendered":
		return BGOutputModeSummary, nil
	default:
		return "", fmt.Errorf("invalid output_mode %q (must be default, summary, or rendered)", raw)
	}
}

func validateBGReadOptions(offset int64, tailBytes int, outputMode BGOutputMode) (BGOutputMode, error) {
	if offset < 0 {
		return "", errors.New("offset must be >= 0")
	}
	if tailBytes < 0 {
		return "", errors.New("tail_bytes must be >= 0")
	}
	if offset > 0 && tailBytes > 0 {
		return "", errors.New("offset and tail_bytes cannot both be > 0")
	}
	mode, err := NormalizeBGOutputMode(string(outputMode))
	if err != nil {
		return "", err
	}
	if offset > 0 && mode == BGOutputModeSummary {
		return "", errors.New("offset cannot be > 0 when output_mode is summary")
	}
	return mode, nil
}

// PollBGWithOptions atomically resolves task id, authorizes its owning project via opts.Authorize,
// and returns task output according to offset, maxBytes, opts.TailBytes, and opts.OutputMode
// without blocking.
func (m *Manager) PollBGWithOptions(id string, offset int64, maxBytes int, opts WaitBGOptions) (*PollResult, error) {
	mode, err := validateBGReadOptions(offset, opts.TailBytes, opts.OutputMode)
	if err != nil {
		return nil, err
	}
	opts.OutputMode = mode
	bt, err := m.lookupBGTaskInfo(id, resolveBGTaskAuthorizer(opts.AuthorizeInfo, opts.Authorize))
	if err != nil {
		return nil, err
	}
	return m.pollBGTaskWithOptions(bt, offset, maxBytes, opts), nil
}

func (m *Manager) pollBGTaskWithOptions(bt *bgTask, offset int64, maxBytes int, opts WaitBGOptions) *PollResult {
	if m.router != nil {
		m.router.TouchDevContainerIfTracked(bt.repoRoot)
	}
	maxBytesExplicit := maxBytes > 0
	if !maxBytesExplicit {
		maxBytes = defaultBGPollMaxBytes
	}

	snap := bt.snapshot()
	tailLimit := resolveTailLimit(maxBytes, opts.TailBytes, maxBytesExplicit)
	if opts.OutputMode == BGOutputModeSummary {
		return m.pollBGSummary(bt, snap, tailLimit, opts.RawOutput)
	}
	if opts.TailBytes > 0 {
		return pollBGTailResult(bt, snap, tailLimit, opts.RawOutput)
	}

	chunk, nextOffset, total, truncated := bt.buf.SliceWithTotal(offset, maxBytes)
	snap.TotalBytes = total
	return &PollResult{
		Task:       snap,
		Output:     string(chunk),
		NextOffset: nextOffset,
		TotalBytes: total,
		Truncated:  truncated,
	}
}

func pollBGTailResult(bt *bgTask, snap BGTaskInfo, limit int, rawOutput bool) *PollResult {
	tail, tailTotal, truncated := bt.buf.TailWithTotal(limit)
	if !rawOutput {
		//Why: Trim leading UTF-8 continuation bytes when slicing from the tail so callers
		// receive valid UTF-8 text instead of a leading replacement rune.
		for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
			tail = tail[1:]
		}
	}
	snap.TotalBytes = tailTotal
	return &PollResult{
		Task:       snap,
		Output:     string(tail),
		NextOffset: tailTotal,
		TotalBytes: tailTotal,
		Truncated:  truncated,
	}
}

// Why: Track whether max_bytes was explicitly supplied so tail_bytes is honored
// predictably in both default tail mode and summary fallback paths without
// treating an explicit max_bytes=32768 as unset.
func resolveTailLimit(maxBytes, tailBytes int, maxBytesExplicit bool) int {
	if tailBytes > 0 {
		if maxBytesExplicit && maxBytes < tailBytes {
			return maxBytes
		}
		return tailBytes
	}
	return maxBytes
}

// isRawFallbackSummary reports whether summary is purely the non-JSONL raw-output
// wrapper ("Final Output:\n<raw>") produced on startup crashes without structured
// events or post-run policy footers.
func isRawFallbackSummary(summary string, rawOut []byte) bool {
	rawTrimmed := strings.TrimSpace(string(rawOut))
	if rawTrimmed == "" {
		return false
	}
	return summary == "Final Output:\n"+rawTrimmed
}

func (m *Manager) pollBGSummary(bt *bgTask, snap BGTaskInfo, outputLimit int, rawOutput bool) *PollResult {
	total := bt.buf.TotalLen()
	snap.TotalBytes = total

	// For non-subagent/non-review tasks, degrade gracefully to tail reading so
	// output_mode="summary" never fails on shell/git/devcontainer tasks.
	if snap.Kind != BGTaskKindReview && snap.Kind != BGTaskKindSubagent {
		return pollBGTailResult(bt, snap, outputLimit, rawOutput)
	}

	//Why: Reuse the cached completion summary when the task is terminal so we avoid
	// re-parsing multi-megabyte JSONL files and preserve post-run footers (such as
	// dispatch_subagent role-policy enforcement) without invoking side-effectful hooks while running.
	bt.mu.Lock()
	cached := bt.renderedSummary
	logPath := bt.info.LogPath
	status := bt.info.Status
	bt.mu.Unlock()

	summary := ""
	if status != BGStatusRunning && cached != "" {
		summary = cached
	} else {
		summary = extractLiveSubagentSummary(bt, logPath, status == BGStatusRunning)
	}
	if summary == "" {
		// Fallback to tail when no structured JSONL events have been emitted yet (e.g. startup crash).
		return pollBGTailResult(bt, snap, outputLimit, rawOutput)
	}

	truncated := false
	if len(summary) > outputLimit {
		summary = truncateUTF8(summary, outputLimit)
		truncated = true
	}
	return &PollResult{
		Task:       snap,
		Output:     summary,
		NextOffset: total,
		TotalBytes: total,
		Truncated:  truncated,
	}
}

type piJSONLEvent struct {
	Type         string          `json:"type"`
	ID           string          `json:"id"`
	ToolName     string          `json:"toolName"`
	Error        string          `json:"error"`
	ErrorMessage string          `json:"errorMessage"`
	Message      json.RawMessage `json:"message"`
	Messages     json.RawMessage `json:"messages"`
}

type piJSONLMessage struct {
	Role         string          `json:"role"`
	Content      json.RawMessage `json:"content"`
	StopReason   string          `json:"stopReason"`
	ErrorMessage string          `json:"errorMessage"`
}

type piJSONLContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// liveSummaryState caches incremental JSONL parse progress per bgTask so repeated
// non-blocking polls on long-running review/subagent tasks only parse newly appended
// bytes instead of rescanning the entire log file from byte 0.
type liveSummaryState struct {
	logPath      string
	logOffset    int64
	skipUntilNL  bool
	lastFileSize int64
	lastBufTotal int64
	lastRunning  bool
	rendered     string
	parseRuns    int

	sessionID    string
	stopReason   string
	errorMessage string
	finalText    string
	toolCalls    []string
	seenTools    map[string]struct{}
	eventCount   int
}

func newLiveSummaryState(logPath string) *liveSummaryState {
	return &liveSummaryState{
		logPath:   logPath,
		seenTools: make(map[string]struct{}),
	}
}

func (st *liveSummaryState) applyLine(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return
	}
	var env piJSONLEvent
	if err := json.Unmarshal(trimmed, &env); err != nil || env.Type == "" {
		return
	}
	st.eventCount++
	switch env.Type {
	case "session":
		if id := strings.TrimSpace(env.ID); id != "" {
			st.sessionID = id
		}
	case "tool_execution_start":
		if name := strings.TrimSpace(env.ToolName); name != "" {
			if _, ok := st.seenTools[name]; !ok && len(st.toolCalls) < maxSummaryToolCalls {
				st.seenTools[name] = struct{}{}
				st.toolCalls = append(st.toolCalls, name)
			}
		}
	case "message_end", "turn_end":
		if len(env.Message) > 0 {
			applyPiJSONLAssistantMessage(env.Message, &st.finalText, &st.stopReason, &st.errorMessage)
		}
	case "agent_end":
		if len(env.Messages) > 0 {
			var msgs []json.RawMessage
			if err := json.Unmarshal(env.Messages, &msgs); err == nil {
				for i := len(msgs) - 1; i >= 0; i-- {
					if applyPiJSONLAssistantMessage(msgs[i], &st.finalText, &st.stopReason, &st.errorMessage) {
						break
					}
				}
			}
		}
	case "error":
		if msg := strings.TrimSpace(env.ErrorMessage); msg != "" {
			st.errorMessage = msg
		} else if msg := strings.TrimSpace(env.Error); msg != "" {
			st.errorMessage = msg
		}
	}
}

func (st *liveSummaryState) format(running bool) string {
	if st.eventCount == 0 {
		return ""
	}
	var b strings.Builder
	if st.sessionID != "" {
		b.WriteString("Session ID: ")
		b.WriteString(st.sessionID)
		b.WriteString("\n")
	}
	if st.stopReason != "" {
		b.WriteString("Stop Reason: ")
		b.WriteString(st.stopReason)
		b.WriteString("\n")
	}
	if len(st.toolCalls) > 0 {
		//Why: Match subagent.FormatParsedSummary ("Tool Calls: a, b") so callers do not
		// see a format change when a task transitions from running to completed.
		b.WriteString("Tool Calls: ")
		b.WriteString(strings.Join(st.toolCalls, ", "))
		b.WriteString("\n")
	}
	if st.errorMessage != "" {
		b.WriteString("Error: ")
		b.WriteString(st.errorMessage)
		b.WriteString("\n")
	}
	if st.finalText != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Final Output:\n")
		b.WriteString(st.finalText)
	} else if running {
		fmt.Fprintf(&b, "Status: running (%d JSONL events processed; waiting for assistant output)\n", st.eventCount)
	}
	return strings.TrimSpace(b.String())
}

func extractLiveSubagentSummary(bt *bgTask, logPath string, running bool) string {
	bt.summaryMu.Lock()
	defer bt.summaryMu.Unlock()

	if logPath != "" {
		//Why: Open via OpenTaskLogReadOnly (pinned dirfd + O_NOFOLLOW|O_NONBLOCK + regular-file
		// verification) instead of raw os.Stat/os.Open so symlinks or FIFOs at <task_log_dir>/<id>.log
		// cannot redirect summary reads or block the control plane.
		if f, openErr := security.OpenTaskLogReadOnly(logPath); openErr == nil {
			defer func() { _ = f.Close() }()
			if summary, ok := advanceLiveSummaryFromFile(bt, f, logPath, running); ok {
				return summary
			}
		}
	}

	if bt.buf == nil {
		return ""
	}
	bufTotal := bt.buf.TotalLen()
	if bt.liveSummary != nil &&
		bt.liveSummary.logPath == "" &&
		bt.liveSummary.lastBufTotal == bufTotal &&
		bt.liveSummary.lastRunning == running {
		return bt.liveSummary.rendered
	}
	raw := bt.buf.Bytes()
	if len(raw) == 0 {
		return ""
	}
	st := newLiveSummaryState("")
	st.parseRuns = 1
	st.consumeReader(bytes.NewReader(raw), running)
	st.lastBufTotal = bufTotal
	st.lastRunning = running
	rendered := st.format(running)
	if bt.redactFn != nil {
		rendered = bt.redactFn(rendered)
	}
	st.rendered = rendered
	bt.liveSummary = st
	return st.rendered
}

func advanceLiveSummaryFromFile(bt *bgTask, f *os.File, logPath string, running bool) (string, bool) {
	fi, err := f.Stat()
	if err != nil {
		return "", false
	}
	size := fi.Size()
	st := bt.liveSummary
	if st == nil || st.logPath != logPath || size < st.logOffset {
		st = newLiveSummaryState(logPath)
		bt.liveSummary = st
	}
	if size == st.lastFileSize && st.lastRunning == running && st.parseRuns > 0 {
		return st.rendered, true
	}

	st.parseRuns++
	delta := size - st.logOffset
	if delta > maxSummaryScanBytes {
		//Why: When unread bytes exceed maxSummaryScanBytes, probe the initial header
		// once for session metadata, then jump to the final maxSummaryScanBytes window
		// aligned to the next newline to bound per-poll CPU and I/O.
		if st.logOffset == 0 {
			header := make([]byte, summaryHeaderProbeBytes)
			if n, _ := f.ReadAt(header, 0); n > 0 {
				savedOffset := st.logOffset
				st.consumeReader(bytes.NewReader(header[:n]), true)
				st.logOffset = savedOffset
			}
		}
		tailStart := size - maxSummaryScanBytes
		if _, seekErr := f.Seek(tailStart, io.SeekStart); seekErr != nil {
			return "", false
		}
		br := bufio.NewReaderSize(io.LimitReader(f, maxSummaryScanBytes), 64*1024)
		_, skipped, _, hasNL, _ := readBoundedLine(br, maxJSONLLineBytes)
		if hasNL {
			st.logOffset = tailStart + skipped
			st.skipUntilNL = false
			st.consumeBuffered(br, running)
		} else {
			//Why: Advance past the scanned newline-free tail window and mark skipUntilNL so
			// subsequent polls make monotonic progress instead of re-reading up to 32 MiB on
			// every growth tick, while discarding the remainder of this oversized line.
			st.logOffset = tailStart + skipped
			st.skipUntilNL = true
		}
	} else {
		if _, seekErr := f.Seek(st.logOffset, io.SeekStart); seekErr != nil {
			return "", false
		}
		br := bufio.NewReaderSize(io.LimitReader(f, maxSummaryScanBytes), 64*1024)
		st.consumeBuffered(br, running)
	}

	st.lastFileSize = size
	st.lastRunning = running
	rendered := st.format(running)
	if bt.redactFn != nil {
		rendered = bt.redactFn(rendered)
	}
	st.rendered = rendered
	//Why: Return fileReadOK=true even when eventCount==0 so no-event crash logs retain
	// their file-backed cache instead of falling through to the buffer path and thrashing.
	return st.rendered, true
}

func (st *liveSummaryState) consumeReader(r io.Reader, running bool) {
	st.consumeBuffered(bufio.NewReaderSize(r, 64*1024), running)
}

func (st *liveSummaryState) consumeBuffered(br *bufio.Reader, running bool) {
	for {
		line, rawBytes, oversized, hasNL, eof := readBoundedLine(br, maxJSONLLineBytes)
		if st.skipUntilNL {
			if rawBytes > 0 {
				st.logOffset += rawBytes
			}
			if hasNL {
				st.skipUntilNL = false
			}
			if eof {
				break
			}
			continue
		}
		if hasNL {
			st.logOffset += rawBytes
			if !oversized {
				st.applyLine(line)
			}
		} else if !running && rawBytes > 0 {
			// Task is terminal; consume an unterminated trailing line once.
			st.logOffset += rawBytes
			if !oversized {
				st.applyLine(line)
			}
		}
		if eof {
			break
		}
	}
}

// parsePiJSONLStream streams LF-delimited `pi --mode json` events with bounded per-line
// memory, stripping token-by-token delta noise (such as message_update / thinking_delta)
// while tolerating malformed or incomplete trailing lines on in-flight tasks.
func parsePiJSONLStream(r io.Reader, running bool) (string, bool) {
	st := newLiveSummaryState("")
	st.consumeReader(r, running)
	if st.eventCount == 0 {
		return "", false
	}
	return st.format(running), true
}

func readBoundedLine(br *bufio.Reader, maxLen int) (line []byte, rawBytes int64, oversized bool, hasNewline bool, eof bool) {
	var acc []byte
	for {
		frag, err := br.ReadSlice('\n')
		rawBytes += int64(len(frag))
		if !oversized {
			if len(acc)+len(frag) > maxLen {
				oversized = true
				acc = nil
			} else if len(frag) > 0 {
				acc = append(acc, frag...)
			}
		}
		if err == nil {
			return acc, rawBytes, oversized, true, false
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return acc, rawBytes, oversized, false, true
	}
}

func applyPiJSONLAssistantMessage(raw json.RawMessage, finalText, stopReason, errorMessage *string) bool {
	var msg piJSONLMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(msg.Role), "assistant") {
		return false
	}
	if text := extractPiJSONLMessageText(msg.Content); text != "" {
		if len(text) > maxSummaryFinalTextBytes {
			text = truncateUTF8(text, maxSummaryFinalTextBytes)
		}
		*finalText = text
	}
	if sr := strings.TrimSpace(msg.StopReason); sr != "" {
		*stopReason = sr
	}
	if em := strings.TrimSpace(msg.ErrorMessage); em != "" {
		*errorMessage = em
	}
	return true
}

func extractPiJSONLMessageText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if trimmed[0] == '[' {
		var blocks []piJSONLContentBlock
		if err := json.Unmarshal(trimmed, &blocks); err != nil {
			return ""
		}
		var parts []string
		for _, blk := range blocks {
			if blk.Type == "text" && strings.TrimSpace(blk.Text) != "" {
				parts = append(parts, blk.Text)
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	}
	return ""
}

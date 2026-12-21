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
)

// BGOutputMode selects how bg_task(action="wait") formats task output.
type BGOutputMode string

const (
	BGOutputModeDefault  BGOutputMode = ""
	BGOutputModeSummary  BGOutputMode = "summary"
	BGOutputModeRendered BGOutputMode = "rendered"

	defaultBGPollMaxBytes    = 32768
	maxSummaryScanBytes      = 32 * 1024 * 1024 // 32 MiB cap when streaming large JSONL logs
	summaryHeaderProbeBytes  = 4096
	maxJSONLLineBytes        = 2 * 1024 * 1024 // 2 MiB per-line cap to prevent OOM on malformed lines
	maxSummaryToolCalls      = 64
	maxSummaryFinalTextBytes = 256 * 1024
)

// NormalizeBGOutputMode validates and normalizes a caller-supplied output_mode value.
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
	if tailBytes < 0 {
		return "", errors.New("tail_bytes must be >= 0")
	}
	if offset > 0 && tailBytes > 0 {
		return "", errors.New("offset and tail_bytes cannot both be > 0")
	}
	return NormalizeBGOutputMode(string(outputMode))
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
	bt, err := m.lookupBGTask(id, opts.Authorize)
	if err != nil {
		return nil, err
	}
	return m.pollBGTaskWithOptions(bt, offset, maxBytes, opts), nil
}

func (m *Manager) pollBGTaskWithOptions(bt *bgTask, offset int64, maxBytes int, opts WaitBGOptions) *PollResult {
	if m.router != nil {
		m.router.TouchDevContainerIfTracked(bt.repoRoot)
	}
	if maxBytes <= 0 {
		maxBytes = defaultBGPollMaxBytes
	}

	snap := bt.snapshot()
	if opts.OutputMode == BGOutputModeSummary {
		return m.pollBGSummary(bt, snap, maxBytes, opts.TailBytes, opts.RawOutput)
	}
	if opts.TailBytes > 0 {
		tail, total, truncated := bt.buf.TailWithTotal(opts.TailBytes)
		if !opts.RawOutput {
			//Why: Trim leading UTF-8 continuation bytes when slicing from the tail so callers
			// receive valid UTF-8 text instead of a leading replacement rune.
			for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
				tail = tail[1:]
			}
		}
		snap.TotalBytes = total
		return &PollResult{
			Task:       snap,
			Output:     string(tail),
			NextOffset: total,
			TotalBytes: total,
			Truncated:  truncated,
		}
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

func (m *Manager) pollBGSummary(bt *bgTask, snap BGTaskInfo, maxBytes int, tailBytes int, rawOutput bool) *PollResult {
	total := bt.buf.TotalLen()
	snap.TotalBytes = total

	// For non-subagent/non-review tasks, degrade gracefully to tail reading so
	// output_mode="summary" never fails on shell/git/devcontainer tasks.
	if snap.Kind != BGTaskKindReview && snap.Kind != BGTaskKindSubagent {
		limit := maxBytes
		if tailBytes > 0 && (tailBytes < limit || maxBytes == defaultBGPollMaxBytes) {
			limit = tailBytes
		}
		tail, tailTotal, truncated := bt.buf.TailWithTotal(limit)
		if !rawOutput {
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
		summary = extractLiveSubagentSummary(logPath, bt.buf, status == BGStatusRunning)
	}
	if summary == "" {
		// Fallback to tail when no structured JSONL events have been emitted yet (e.g. startup crash).
		tail, tailTotal, truncated := bt.buf.TailWithTotal(maxBytes)
		if !rawOutput {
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

	truncated := false
	if len(summary) > maxBytes {
		summary = truncateUTF8(summary, maxBytes)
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

func extractLiveSubagentSummary(logPath string, buf *lockedBuffer, running bool) string {
	if logPath != "" {
		if f, err := os.Open(logPath); err == nil {
			defer func() { _ = f.Close() }()
			if summary, ok := parsePiJSONLFileBounded(f, running); ok {
				return summary
			}
		}
	}
	if buf == nil {
		return ""
	}
	raw := buf.Bytes()
	if len(raw) == 0 {
		return ""
	}
	summary, _ := parsePiJSONLStream(bytes.NewReader(raw), running)
	return summary
}

func parsePiJSONLFileBounded(f *os.File, running bool) (string, bool) {
	fi, err := f.Stat()
	if err != nil || fi.Size() <= maxSummaryScanBytes {
		return parsePiJSONLStream(io.LimitReader(f, maxSummaryScanBytes), running)
	}
	//Why: For logs exceeding maxSummaryScanBytes, read the initial header (for the session
	// event) plus the final maxSummaryScanBytes window so we preserve session metadata and
	// never miss the terminal assistant message/agent_end while bounding total I/O.
	header := make([]byte, summaryHeaderProbeBytes)
	n, _ := f.ReadAt(header, 0)
	header = header[:n]
	tailStart := fi.Size() - maxSummaryScanBytes
	if _, seekErr := f.Seek(tailStart, io.SeekStart); seekErr != nil {
		return "", false
	}
	combined := io.MultiReader(bytes.NewReader(header), bytes.NewReader([]byte{'\n'}), io.LimitReader(f, maxSummaryScanBytes))
	return parsePiJSONLStream(combined, running)
}

// parsePiJSONLStream streams LF-delimited `pi --mode json` events with bounded per-line
// memory, stripping token-by-token delta noise (such as message_update / thinking_delta)
// while tolerating malformed or incomplete trailing lines on in-flight tasks.
func parsePiJSONLStream(r io.Reader, running bool) (string, bool) {
	br := bufio.NewReaderSize(r, 64*1024)
	var (
		sessionID    string
		stopReason   string
		errorMessage string
		finalText    string
		toolCalls    []string
		seenTools    = make(map[string]struct{})
		totalTools   int
		eventCount   int
	)

	for {
		line, oversized, eof := readBoundedLine(br, maxJSONLLineBytes)
		if !oversized {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				var env piJSONLEvent
				if err := json.Unmarshal(trimmed, &env); err == nil && env.Type != "" {
					eventCount++
					switch env.Type {
					case "session":
						if id := strings.TrimSpace(env.ID); id != "" {
							sessionID = id
						}
					case "tool_execution_start":
						if name := strings.TrimSpace(env.ToolName); name != "" {
							totalTools++
							if _, ok := seenTools[name]; !ok && len(toolCalls) < maxSummaryToolCalls {
								seenTools[name] = struct{}{}
								toolCalls = append(toolCalls, name)
							}
						}
					case "message_end", "turn_end":
						if len(env.Message) > 0 {
							applyPiJSONLAssistantMessage(env.Message, &finalText, &stopReason, &errorMessage)
						}
					case "agent_end":
						if len(env.Messages) > 0 {
							var msgs []json.RawMessage
							if err := json.Unmarshal(env.Messages, &msgs); err == nil {
								for i := len(msgs) - 1; i >= 0; i-- {
									if applyPiJSONLAssistantMessage(msgs[i], &finalText, &stopReason, &errorMessage) {
										break
									}
								}
							}
						}
					case "error":
						if msg := strings.TrimSpace(env.ErrorMessage); msg != "" {
							errorMessage = msg
						} else if msg := strings.TrimSpace(env.Error); msg != "" {
							errorMessage = msg
						}
					}
				}
			}
		}
		if eof {
			break
		}
	}

	if eventCount == 0 {
		return "", false
	}

	var b strings.Builder
	if sessionID != "" {
		b.WriteString("Session ID: ")
		b.WriteString(sessionID)
		b.WriteString("\n")
	}
	if stopReason != "" {
		b.WriteString("Stop Reason: ")
		b.WriteString(stopReason)
		b.WriteString("\n")
	}
	if len(toolCalls) > 0 {
		fmt.Fprintf(&b, "Tool Calls (%d): %s\n", totalTools, strings.Join(toolCalls, ", "))
	}
	if errorMessage != "" {
		b.WriteString("Error: ")
		b.WriteString(errorMessage)
		b.WriteString("\n")
	}
	if finalText != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Final Output:\n")
		b.WriteString(finalText)
	} else if running {
		fmt.Fprintf(&b, "Status: running (%d JSONL events processed; waiting for assistant output)\n", eventCount)
	}
	return strings.TrimSpace(b.String()), true
}

func readBoundedLine(br *bufio.Reader, maxLen int) (line []byte, oversized bool, eof bool) {
	var acc []byte
	for {
		frag, err := br.ReadSlice('\n')
		if !oversized {
			if len(acc)+len(frag) > maxLen {
				oversized = true
				acc = nil
			} else if len(frag) > 0 {
				acc = append(acc, frag...)
			}
		}
		if err == nil {
			return acc, oversized, false
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return acc, oversized, true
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

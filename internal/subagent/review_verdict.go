package subagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// IsAbnormalReviewStopReason reports whether a non-empty subagent stop reason
// indicates abnormal termination rather than a normal completion ("stop" or "end_turn").
// Why: Shared single source of truth between Engine.Run stderr preservation and
// serial_modules shard status classification so drivers emitting "end_turn" behave identically.
func IsAbnormalReviewStopReason(stopReason string) bool {
	s := strings.TrimSpace(stopReason)
	if s == "" {
		return false
	}
	return !strings.EqualFold(s, "stop") && !strings.EqualFold(s, "end_turn")
}

func isVerdictTokenByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isKnownVerdictToken(tok string) bool {
	switch tok {
	case "REQUEST_CHANGES", "INCOMPLETE", "COMMENT", "APPROVE":
		return true
	default:
		return false
	}
}

func trimVerdictSeparator(s string) (string, bool) {
	for _, sep := range []string{":", "-", "=", "—", "–"} {
		if strings.HasPrefix(s, sep) {
			return strings.TrimPrefix(s, sep), true
		}
	}
	return s, false
}

// isImmediateVerdictOptionsList reports whether the text immediately following a
// verdict token enumerates another bare verdict option (e.g. "APPROVE | REQUEST_CHANGES",
// "APPROVE / COMMENT", "APPROVE, REQUEST_CHANGES, or COMMENT") rather than explanatory prose.
func isImmediateVerdictOptionsList(rest string) bool {
	rest = strings.TrimLeft(rest, "\"'")
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return false
	}
	if rest[0] != '|' && rest[0] != '/' && rest[0] != ',' {
		return false
	}
	next := strings.TrimLeft(rest[1:], "\"' \t")
	if strings.HasPrefix(next, "OR") && (len(next) == 2 || !isVerdictTokenByte(next[2])) {
		next = strings.TrimLeft(next[2:], "\"' \t")
	}
	if next == "" || !isVerdictTokenByte(next[0]) {
		return false
	}
	end := 0
	for end < len(next) && isVerdictTokenByte(next[end]) {
		end++
	}
	return isKnownVerdictToken(next[:end])
}

// hasValidVerdictBoundary requires that a verdict token is followed only by
// end-of-line or explicit separator/punctuation (never trailing prose words
// like "APPROVE is premature").
func hasValidVerdictBoundary(rest string) bool {
	rest = strings.TrimLeft(rest, "\"'")
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return true
	}
	if strings.HasPrefix(rest, "—") || strings.HasPrefix(rest, "–") || strings.HasPrefix(rest, "：") || strings.HasPrefix(rest, "（") {
		return true
	}
	switch rest[0] {
	case ':', '-', '=', '(', '[', '.', ',', ';', '!':
		return true
	default:
		return false
	}
}

// parseAnchoredVerdictValue extracts an anchored verdict token at the start of a
// plain-text verdict value (already stripped of Markdown syntax by goldmark).
// Why: Enforce strict leading + trailing token boundaries so negated prose
// (e.g. "APPROVE is not warranted") or echoed option lists cannot spoof a verdict.
func parseAnchoredVerdictValue(upper string) (string, bool) {
	candidate := strings.TrimLeft(upper, "\"' \t")
	if candidate == "" || !isVerdictTokenByte(candidate[0]) {
		return "", false
	}
	end := 0
	for end < len(candidate) && isVerdictTokenByte(candidate[end]) {
		end++
	}
	tok := candidate[:end]
	rest := candidate[end:]
	if !isKnownVerdictToken(tok) || isImmediateVerdictOptionsList(rest) || !hasValidVerdictBoundary(rest) {
		return "", false
	}
	return tok, true
}

func writeInlinePlainText(n ast.Node, src []byte, b *strings.Builder) {
	for child := n.FirstChild(); child != nil; child = child.NextSibling() {
		switch v := child.(type) {
		case *ast.Text:
			b.Write(v.Segment.Value(src))
			if v.SoftLineBreak() || v.HardLineBreak() {
				b.WriteByte('\n')
			}
		case *ast.String:
			b.Write(v.Value)
		default:
			writeInlinePlainText(child, src, b)
		}
	}
}

func extractBlockPlainLines(n ast.Node, src []byte) []string {
	var b strings.Builder
	writeInlinePlainText(n, src, &b)
	return strings.Split(b.String(), "\n")
}

func parseVerdictLabelLine(upper string, allowStandalone bool) (tok string, hasTok bool, expectNext bool) {
	if !strings.HasPrefix(upper, "VERDICT") {
		return "", false, false
	}
	after := upper[len("VERDICT"):]
	if len(after) > 0 && isVerdictTokenByte(after[0]) {
		return "", false, false
	}
	after = strings.TrimLeft(after, " \t")
	afterSep, hasSep := trimVerdictSeparator(after)
	if strings.TrimSpace(afterSep) == "" {
		if hasSep || allowStandalone {
			return "", false, true
		}
		return "", false, false
	}
	if !hasSep {
		return "", false, false
	}
	t, ok := parseAnchoredVerdictValue(afterSep)
	return t, ok, false
}

func walkVerdictBlocks(parent ast.Node, src []byte, expectNext *bool, found *string) bool {
	record := func(tok string) bool {
		//Why: Fail closed if conflicting verdicts appear outside code blocks so
		// an earlier quote or ambiguous output never silently reports APPROVE.
		if *found != "" && *found != tok {
			return false
		}
		*found = tok
		return true
	}
	for n := parent.FirstChild(); n != nil; n = n.NextSibling() {
		switch n.(type) {
		case *ast.FencedCodeBlock, *ast.CodeBlock, *ast.HTMLBlock:
			*expectNext = false
		case *ast.Blockquote, *ast.List, *ast.ListItem:
			if !walkVerdictBlocks(n, src, expectNext, found) {
				return false
			}
		case *ast.Heading:
			*expectNext = false
			lines := extractBlockPlainLines(n, src)
			if len(lines) == 0 {
				continue
			}
			upper := strings.ToUpper(strings.TrimSpace(strings.Join(lines, " ")))
			tok, hasTok, next := parseVerdictLabelLine(upper, true)
			if hasTok && !record(tok) {
				return false
			}
			*expectNext = next
		case *ast.Paragraph, *ast.TextBlock:
			_, startsWithEmphasis := n.FirstChild().(*ast.Emphasis)
			for i, rawLine := range extractBlockPlainLines(n, src) {
				upper := strings.ToUpper(strings.TrimSpace(rawLine))
				if upper == "" {
					continue
				}
				if *expectNext {
					*expectNext = false
					if tok, ok := parseAnchoredVerdictValue(upper); ok {
						if !record(tok) {
							return false
						}
						continue
					}
				}
				tok, hasTok, next := parseVerdictLabelLine(upper, i == 0 && startsWithEmphasis)
				if hasTok && !record(tok) {
					return false
				}
				if next {
					*expectNext = true
				}
			}
		default:
			*expectNext = false
		}
	}
	return true
}

// ParseReviewVerdict extracts APPROVE, REQUEST_CHANGES, COMMENT, or INCOMPLETE from review output
// using github.com/yuin/goldmark's CommonMark AST parser instead of hand-rolled Markdown scanning.
func ParseReviewVerdict(raw string) string {
	src := []byte(raw)
	doc := goldmark.DefaultParser().Parse(text.NewReader(src))
	var (
		expectNext bool
		found      string
	)
	if !walkVerdictBlocks(doc, src, &expectNext, &found) {
		return "INCOMPLETE"
	}
	if found != "" {
		return found
	}
	return "UNKNOWN"
}

func classifyStructuredJSONError(raw string) (string, bool) {
	start := strings.IndexByte(raw, '{')
	end := strings.LastIndexByte(raw, '}')
	if start < 0 || end <= start {
		return "", false
	}
	var payload struct {
		Type       string `json:"type"`
		Code       string `json:"code"`
		Status     int    `json:"status"`
		StatusCode int    `json:"statusCode"`
		Error      struct {
			Type       string `json:"type"`
			Code       string `json:"code"`
			Status     int    `json:"status"`
			StatusCode int    `json:"statusCode"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw[start:end+1]), &payload); err != nil {
		return "", false
	}
	for _, status := range []int{payload.Status, payload.StatusCode, payload.Error.Status, payload.Error.StatusCode} {
		switch status {
		case 429:
			return "rate_limit", true
		case 502, 503, 504:
			return "upstream_unavailable", true
		}
	}
	for _, kind := range []string{payload.Error.Type, payload.Error.Code, payload.Type, payload.Code} {
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "rate_limit_error", "overloaded_error", "too_many_requests":
			return "rate_limit", true
		case "und_err_socket", "econnreset", "epipe":
			return "socket_closed", true
		case "und_err_connect_timeout", "etimedout":
			return "connect_timeout", true
		case "upstream_interrupted", "eai_again", "enotfound":
			return "upstream_interrupted", true
		}
	}
	return "", false
}

// ClassifyTransientReviewError classifies retryable upstream transport/availability
// failures strictly from trusted error channels (runErr, ErrorMessage, StopReason)
// and NEVER from model FinalText so untrusted repository content cannot trigger retries
// or circuit-breaker trips.
func ClassifyTransientReviewError(runErr error, errorMessage, stopReason string) (string, bool) {
	if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
		return "", false
	}
	if errors.Is(runErr, io.EOF) || errors.Is(runErr, io.ErrUnexpectedEOF) {
		return "socket_closed", true
	}
	var netErr net.Error
	if errors.As(runErr, &netErr) && netErr.Timeout() {
		return "connect_timeout", true
	}
	if cat, ok := classifyStructuredJSONError(errorMessage); ok {
		return cat, true
	}
	//Why: The pi subagent runs as an external Node.js subprocess whose undici/provider
	// errors cross the process boundary via stderr/JSONL strings rather than Go errors;
	// match only canonical transport/HTTP error codes on trusted error channels.
	var parts []string
	if runErr != nil {
		parts = append(parts, runErr.Error())
	}
	if s := strings.TrimSpace(errorMessage); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(stopReason); s != "" {
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "", false
	}
	lower := strings.ToLower(strings.Join(parts, " "))
	matchAny := func(needles ...string) bool {
		for _, n := range needles {
			if strings.Contains(lower, n) {
				return true
			}
		}
		return false
	}
	switch {
	case matchAny("und_err_socket", "other side closed", "econnreset", "connection reset by peer", "epipe", "broken pipe", "unexpected eof"):
		return "socket_closed", true
	case matchAny("und_err_connect_timeout", "connect timeout", "etimedout", "i/o timeout"):
		return "connect_timeout", true
	case matchAny("upstream_interrupted", "connection error", "fetch failed", "eai_again", "enotfound", "temporary failure in name resolution"):
		return "upstream_interrupted", true
	case matchAny("http 429", "status 429", "status code 429", "too many requests", "rate_limit_error", "rate limit", "overloaded_error"):
		return "rate_limit", true
	case matchAny("http 502", "http 503", "http 504", "status 502", "status 503", "status 504", "status code 502", "status code 503", "status code 504", "bad gateway", "service unavailable", "gateway timeout"):
		return "upstream_unavailable", true
	default:
		return "", false
	}
}

// Why: A shard that exits 0 without emitting a recognized verdict (UNKNOWN, empty, or
// malformed) must not silently degrade to a passing COMMENT; treat any non-terminal
// verdict alongside execution errors/timeouts as incomplete so the parent task fails.
func isShardIncomplete(o ReviewShardOutcome) bool {
	if o.Status != "completed" || o.TimedOut || o.ExitCode != 0 {
		return true
	}
	switch strings.ToUpper(strings.TrimSpace(o.Verdict)) {
	case "APPROVE", "COMMENT", "REQUEST_CHANGES":
		return false
	default:
		return true
	}
}

// HasIncompleteReviewShards reports whether any shard failed, timed out, exited non-zero,
// or reported an INCOMPLETE / missing / unparseable verdict.
// Why: AggregateReviewVerdict intentionally displays REQUEST_CHANGES ahead of INCOMPLETE,
// and any incomplete shard must still fail the parent task.
func HasIncompleteReviewShards(outcomes []ReviewShardOutcome) bool {
	for _, o := range outcomes {
		if isShardIncomplete(o) {
			return true
		}
	}
	return false
}

// AggregateReviewVerdict computes the overall verdict across shard outcomes.
// Precedence: REQUEST_CHANGES > INCOMPLETE (failed/timed out/INCOMPLETE/UNKNOWN) > COMMENT > APPROVE.
func AggregateReviewVerdict(outcomes []ReviewShardOutcome) string {
	if len(outcomes) == 0 {
		return "COMMENT"
	}
	hasIncomplete := false
	hasComment := false
	for _, o := range outcomes {
		if strings.EqualFold(o.Verdict, "REQUEST_CHANGES") {
			return "REQUEST_CHANGES"
		}
		if isShardIncomplete(o) {
			hasIncomplete = true
		} else if strings.EqualFold(o.Verdict, "COMMENT") {
			hasComment = true
		}
	}
	if hasIncomplete {
		return "INCOMPLETE"
	}
	if hasComment {
		return "COMMENT"
	}
	return "APPROVE"
}

const (
	// DefaultMaxShardedReportBytes keeps the aggregated markdown report well below
	// task.maxBGMemoryBytes (1 MiB) so cached output_mode="summary" never silently
	// splices mid-table while preserving the full verdict summary and bounded shard text.
	DefaultMaxShardedReportBytes = 512 * 1024
	// DefaultMaxShardFinalTextBytes bounds each shard's retained FinalText in memory
	// so large multi-shard reviews cannot accumulate unbounded memory.
	DefaultMaxShardFinalTextBytes = 128 * 1024
	defaultMaxShardedReportBytes  = DefaultMaxShardedReportBytes
	defaultMaxShardFinalTextBytes = DefaultMaxShardFinalTextBytes
)

// BoundShardFinalText trims an individual shard's FinalText to maxBytes (defaulting
// to defaultMaxShardFinalTextBytes) with an explicit truncation marker.
// Why: Bounds per-shard memory retention after verdict parsing while keeping the
// most relevant leading findings intact.
func BoundShardFinalText(text string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = defaultMaxShardFinalTextBytes
	}
	trimmed := strings.TrimSpace(text)
	if len(trimmed) <= maxBytes {
		return trimmed
	}
	const marker = "\n... [shard output truncated to stay within summary budget]"
	budget := maxBytes - len(marker)
	if budget <= 0 {
		return truncateUTF8Bytes(trimmed, maxBytes)
	}
	return strings.TrimRight(truncateUTF8Bytes(trimmed, budget), "\n") + marker
}

// DefaultMaxShardErrorMessageBytes caps an individual shard's retained ErrorMessage.
const DefaultMaxShardErrorMessageBytes = 4 * 1024

// BoundShardErrorMessage trims an individual shard's ErrorMessage to maxBytes
// (defaulting to DefaultMaxShardErrorMessageBytes) with an explicit truncation marker.
func BoundShardErrorMessage(text string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxShardErrorMessageBytes
	}
	trimmed := strings.TrimSpace(text)
	if len(trimmed) <= maxBytes {
		return trimmed
	}
	const marker = " ... [truncated]"
	if budget := maxBytes - len(marker); budget > 0 {
		return truncateUTF8Bytes(trimmed, budget) + marker
	}
	return truncateUTF8Bytes(trimmed, maxBytes)
}

// FormatShardedReviewReport formats all shard outcomes into one unified markdown report.
func FormatShardedReviewReport(verdict string, outcomes []ReviewShardOutcome) string {
	return FormatShardedReviewReportBounded(verdict, outcomes, defaultMaxShardedReportBytes)
}

// FormatShardedReviewReportBounded formats all shard outcomes into one unified markdown
// report strictly bounded to maxTotalBytes (<= 0 disables total bounding) so the verdict
// header and summary table are preserved within budget and any clipped sections are marked.
func FormatShardedReviewReportBounded(verdict string, outcomes []ReviewShardOutcome, maxTotalBytes int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Verdict**: `%s`\n\n", verdict)
	fmt.Fprintf(&b, "**Sharded Review Summary** (%d shards, executed serially)\n\n", len(outcomes))
	b.WriteString("| # | Module | Files | Status | Verdict | Duration |\n")
	b.WriteString("|---|--------|-------|--------|---------|----------|\n")
	for _, o := range outcomes {
		safeMod := sanitizeMarkdownModuleName(o.Shard.Module)
		fmt.Fprintf(&b, "| %d/%d | `%s` | %d | %s | `%s` | %.1fs |\n",
			o.Shard.Index, o.Shard.Total, safeMod, len(o.Shard.Files),
			o.Status, o.Verdict, float64(o.DurationMs)/1000.0)
	}
	const (
		shardTruncMarker    = "\n... [shard section truncated to stay within aggregated report budget]"
		reportOmittedFooter = "\n... [remaining shard sections omitted to stay within aggregated report budget]\n"
	)
	//Why: Enforce maxTotalBytes strictly across header, shard headers, and markers so
	// high shard counts can never overflow the in-memory BG task summary buffer.
	if maxTotalBytes > 0 && b.Len() >= maxTotalBytes {
		if cut := maxTotalBytes - len(reportOmittedFooter); cut > 0 {
			return strings.TrimRight(truncateUTF8Bytes(b.String(), cut), "\n") + reportOmittedFooter
		}
		return truncateUTF8Bytes(b.String(), maxTotalBytes)
	}
	for i, o := range outcomes {
		var secHdr strings.Builder
		safeMod := sanitizeMarkdownModuleName(o.Shard.Module)
		fmt.Fprintf(&secHdr, "\n---\n\n### Shard %d/%d: `%s` (`%s`)\n\n",
			o.Shard.Index, o.Shard.Total, safeMod, o.Verdict)
		if o.ErrorMessage != "" {
			errBudget := DefaultMaxShardErrorMessageBytes
			if maxTotalBytes > 0 {
				if maxErr := maxTotalBytes / 4; maxErr > 0 && maxErr < errBudget {
					errBudget = maxErr
				}
			}
			fmt.Fprintf(&secHdr, "Error: %s\n\n", BoundShardErrorMessage(o.ErrorMessage, errBudget))
		}
		headerStr := secHdr.String()
		if maxTotalBytes > 0 {
			// Reserve space for one bounded footer in case later shards must be omitted.
			reserve := len(reportOmittedFooter)
			if i == len(outcomes)-1 {
				reserve = 0
			}
			if b.Len()+len(headerStr)+reserve >= maxTotalBytes {
				rem := maxTotalBytes - b.Len()
				if rem >= len(reportOmittedFooter) {
					b.WriteString(reportOmittedFooter)
				} else if rem > 0 {
					b.WriteString(truncateUTF8Bytes(reportOmittedFooter, rem))
				}
				break
			}
		}
		b.WriteString(headerStr)
		if t := strings.TrimSpace(o.FinalText); t != "" {
			if maxTotalBytes > 0 {
				remainingShards := len(outcomes) - i
				reserve := len(reportOmittedFooter)
				if remainingShards == 1 {
					reserve = 0
				}
				avail := maxTotalBytes - b.Len() - reserve - 1
				if avail <= 0 {
					continue
				}
				perShardBudget := avail / remainingShards
				if perShardBudget <= 0 {
					perShardBudget = avail
				}
				if len(t) > perShardBudget {
					if cut := perShardBudget - len(shardTruncMarker); cut > 0 {
						t = strings.TrimRight(truncateUTF8Bytes(t, cut), "\n") + shardTruncMarker
					} else {
						t = truncateUTF8Bytes(strings.TrimSpace(shardTruncMarker), perShardBudget)
					}
				}
			}
			b.WriteString(t)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// SanitizeModuleDisplay strips/replaces control characters (including newlines)
// from repository-controlled module names before rendering them into progress logs
// or review prompt metadata.
func SanitizeModuleDisplay(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// sanitizeMarkdownModuleName applies a strict character allowlist to repository-controlled
// module paths and symbol names before rendering them into Markdown tables and headings,
// eliminating GFM table/code-span/backslash escaping edge cases by construction.
func sanitizeMarkdownModuleName(module string) string {
	var b strings.Builder
	b.Grow(len(module))
	for _, r := range module {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		case r == '/' || r == '.' || r == '-' || r == '_' || r == '+' || r == '@' || r == ':' || r == ' ' || r == '(' || r == ')' || r == '*':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.TrimSpace(b.String())
}

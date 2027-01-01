package subagent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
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

// Why: Hand-rolled minimal fenced-code-block toggle (backtick/tilde >= 3) avoids pulling
// a full Markdown AST parser dependency solely to ignore quoted verdict examples inside
// code fences during line-anchored ParseReviewVerdict scanning.
func updateMarkdownFence(trimmedRaw string, inFence bool, fenceChar byte, fenceLen int) (bool, byte, int, bool) {
	if len(trimmedRaw) < 3 || (trimmedRaw[0] != '`' && trimmedRaw[0] != '~') {
		return inFence, fenceChar, fenceLen, false
	}
	ch := trimmedRaw[0]
	n := 0
	for n < len(trimmedRaw) && trimmedRaw[n] == ch {
		n++
	}
	if !inFence && n >= 3 {
		return true, ch, n, true
	}
	if inFence && ch == fenceChar && n >= fenceLen && strings.TrimSpace(trimmedRaw[n:]) == "" {
		return false, 0, 0, true
	}
	return inFence, fenceChar, fenceLen, false
}

func isIndentedMarkdownCodeLine(line string) bool {
	return strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "    ")
}

// isImmediateVerdictOptionsList reports whether the text immediately following a
// verdict token enumerates another bare verdict option (e.g. "APPROVE | REQUEST_CHANGES",
// "APPROVE / COMMENT", "APPROVE, REQUEST_CHANGES, or COMMENT") rather than explanatory prose.
func isImmediateVerdictOptionsList(rest string) bool {
	rest = strings.TrimLeft(rest, "*_`\"'~")
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return false
	}
	if rest[0] != '|' && rest[0] != '/' && rest[0] != ',' {
		return false
	}
	next := strings.TrimLeft(rest[1:], "*_`\"'~ \t")
	if strings.HasPrefix(next, "OR") && (len(next) == 2 || !isVerdictTokenByte(next[2])) {
		next = strings.TrimLeft(next[2:], "*_`\"'~ \t")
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
// optional closing inline formatting and either end-of-line or explicit
// separator/punctuation (never trailing prose words like "APPROVE is premature").
func hasValidVerdictBoundary(rest string) bool {
	rest = strings.TrimLeft(rest, "*_`\"'~")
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

// parseLeadingVerdictToken extracts an anchored verdict token at the start of a
// verdict value (either on the line immediately following a standalone Verdict
// heading/label or immediately after a single-line Verdict separator).
// Why: Enforce strict leading + trailing token boundaries so negated prose
// (e.g. "APPROVE is not warranted") or echoed option lists cannot spoof a verdict,
// while allowing valid verdicts with trailing rationale mentioning other words.
func parseLeadingVerdictToken(upper string) (string, bool) {
	candidate := strings.TrimLeft(upper, "-*+>_`\"' \t")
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

// ParseReviewVerdict extracts APPROVE, REQUEST_CHANGES, COMMENT, or INCOMPLETE from review output.
// Why: Support both single-line labels ("**Verdict**: `APPROVE`") and multiline
// Markdown headings/labels ("## Verdict\n\n`REQUEST_CHANGES`", "### Verdict:\nREQUEST_CHANGES",
// "**Verdict**\nAPPROVE"), anchoring strictly to the immediate verdict token so prose
// mentioning "verdict" mid-sentence or trailing commentary cannot flip the verdict.
func ParseReviewVerdict(text string) string {
	var (
		inFence               bool
		fenceChar             byte
		fenceLen              int
		expectNextLineVerdict bool
		found                 string
	)
	recordVerdict := func(tok string) bool {
		//Why: Fail closed if conflicting verdicts appear outside fenced blocks so
		// an earlier quote or ambiguous output never silently reports APPROVE.
		if found != "" && found != tok {
			return false
		}
		found = tok
		return true
	}
	for _, line := range strings.Split(text, "\n") {
		trimmedRaw := strings.TrimSpace(line)
		var toggled bool
		inFence, fenceChar, fenceLen, toggled = updateMarkdownFence(trimmedRaw, inFence, fenceChar, fenceLen)
		if toggled {
			expectNextLineVerdict = false
			continue
		}
		if inFence {
			continue
		}
		if isIndentedMarkdownCodeLine(line) {
			expectNextLineVerdict = false
			continue
		}
		if trimmedRaw == "" {
			continue
		}
		upper := strings.ToUpper(trimmedRaw)
		if expectNextLineVerdict {
			expectNextLineVerdict = false
			if tok, ok := parseLeadingVerdictToken(upper); ok {
				if !recordVerdict(tok) {
					return "INCOMPLETE"
				}
				continue
			}
		}
		trimmed := strings.TrimLeft(upper, "#-*+>_` \t")
		if !strings.HasPrefix(trimmed, "VERDICT") {
			continue
		}
		after := trimmed[len("VERDICT"):]
		if len(after) > 0 && isVerdictTokenByte(after[0]) {
			continue
		}
		after = strings.TrimLeft(after, "*_` \t")
		afterSep, hasSep := trimVerdictSeparator(after)
		if strings.Trim(afterSep, "*_` \t") == "" {
			isHeading := strings.HasPrefix(trimmedRaw, "#")
			isBold := strings.HasPrefix(trimmedRaw, "**") || strings.HasPrefix(trimmedRaw, "__")
			if hasSep || isHeading || isBold {
				expectNextLineVerdict = true
			}
			continue
		}
		if !hasSep {
			continue
		}
		if tok, ok := parseLeadingVerdictToken(afterSep); ok && !recordVerdict(tok) {
			return "INCOMPLETE"
		}
	}
	if found != "" {
		return found
	}
	return "UNKNOWN"
}

// ClassifyTransientReviewError classifies retryable upstream transport/availability
// failures strictly from trusted error channels (runErr, ErrorMessage, StopReason)
// and NEVER from model FinalText so untrusted repository content cannot trigger retries
// or circuit-breaker trips.
func ClassifyTransientReviewError(runErr error, errorMessage, stopReason string) (string, bool) {
	if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
		return "", false
	}
	var netErr net.Error
	if errors.As(runErr, &netErr) && netErr.Timeout() {
		return "connect_timeout", true
	}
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
	case matchAny("http 429", "status 429", "status code 429", "too many requests", "rate limit", "overloaded_error"):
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

// Why: Repository-controlled directory names may contain control chars, backslashes,
// pipes, or backticks; escape backslashes before pipes so sequences like `\|` cannot
// break GFM table cells, and neutralize backticks and control characters.
func sanitizeMarkdownModuleName(module string) string {
	var b strings.Builder
	b.Grow(len(module))
	for _, r := range module {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		case r == '\\':
			b.WriteString(`\\`)
		case r == '|':
			b.WriteString(`\|`)
		case r == '`':
			b.WriteByte('\'')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

package subagent

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"sort"
	"strings"
)

// ReviewShard represents one deterministic module-directory slice of a sharded
// full or diff code review.
type ReviewShard struct {
	Index  int      `json:"index"`
	Total  int      `json:"total"`
	Module string   `json:"module"`
	Files  []string `json:"files"`
}

// ReviewShardOutcome captures the execution status and review result of one shard.
type ReviewShardOutcome struct {
	Shard        ReviewShard `json:"shard"`
	Verdict      string      `json:"verdict"`
	Status       string      `json:"status"`
	ExitCode     int         `json:"exit_code"`
	DurationMs   int64       `json:"duration_ms"`
	TimedOut     bool        `json:"timed_out"`
	ErrorMessage string      `json:"error_message,omitempty"`
	FinalText    string      `json:"final_text,omitempty"`
	StopReason   string      `json:"stop_reason,omitempty"`
}

const (
	// DefaultMaxReviewShards bounds the maximum number of serial review shards
	// created by PlanReviewShards so repositories with hundreds/thousands of
	// directories cannot trigger unbounded sequential subagent runs.
	DefaultMaxReviewShards = 32
)

// PlanReviewShards groups repo-relative file paths into deterministic, sorted
// module-directory shards, capped at DefaultMaxReviewShards.
// Why: Grouping by the first two directory segments (e.g. internal/subagent,
// scripts/ui) keeps each pi review session within the 512 MiB memory ceiling.
// When all files share a single bucket (e.g. a subtree-scoped review), we
// automatically deepen by one segment so serial sharding still breaks up large modules.
func PlanReviewShards(files []string) []ReviewShard {
	return PlanReviewShardsWithLimit(files, DefaultMaxReviewShards)
}

// PlanReviewShardsWithLimit groups files into deterministic module shards capped at maxShards (<=0 disables cap).
func PlanReviewShardsWithLimit(files []string, maxShards int) []ReviewShard {
	seen := make(map[string]struct{}, len(files))
	clean := make([]string, 0, len(files))
	for _, raw := range files {
		//Why: Preserve raw NUL-parsed POSIX paths (which may contain leading/trailing
		// spaces or backslashes); only strip an explicit "./" prefix.
		f := strings.TrimPrefix(raw, "./")
		if f == "" {
			continue
		}
		if _, dup := seen[f]; dup {
			continue
		}
		seen[f] = struct{}{}
		clean = append(clean, f)
	}
	if len(clean) == 0 {
		return nil
	}
	sort.Strings(clean)

	depth := 2
	buckets := groupFilesByModuleDepth(clean, depth)
	for len(buckets) == 1 && depth < 6 {
		next := groupFilesByModuleDepth(clean, depth+1)
		if len(next) <= 1 {
			if hasDeeperDir(clean, depth+1) {
				depth++
				continue
			}
			break
		}
		buckets = next
		break
	}

	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	if maxShards > 0 && len(keys) > maxShards {
		//Why: Fold overflow module buckets into one deterministic catch-all shard
		// so untrusted or huge repos with thousands of directories stay bounded.
		keep := maxShards - 1
		overflowKeys := keys[keep:]
		var merged []string
		for _, k := range overflowKeys {
			merged = append(merged, buckets[k]...)
			delete(buckets, k)
		}
		sort.Strings(merged)
		catchAllName := fmt.Sprintf("other (%d modules)", len(overflowKeys))
		//Why: Avoid colliding with an existing kept directory name like "other (2 modules)".
		if _, exists := buckets[catchAllName]; exists {
			for n := 2; ; n++ {
				candidate := fmt.Sprintf("other (%d modules, #%d)", len(overflowKeys), n)
				if _, taken := buckets[candidate]; !taken {
					catchAllName = candidate
					break
				}
			}
		}
		if keep == 0 {
			keys = []string{catchAllName}
		} else {
			keys = append(keys[:keep:keep], catchAllName)
		}
		buckets[catchAllName] = merged
	}

	shards := make([]ReviewShard, 0, len(keys))
	total := len(keys)
	for i, k := range keys {
		list := buckets[k]
		sort.Strings(list)
		shards = append(shards, ReviewShard{
			Index:  i + 1,
			Total:  total,
			Module: k,
			Files:  list,
		})
	}
	return shards
}

func groupFilesByModuleDepth(files []string, depth int) map[string][]string {
	buckets := make(map[string][]string)
	for _, f := range files {
		dir := path.Dir(f)
		var key string
		if dir == "." || dir == "" {
			key = "."
		} else {
			parts := strings.Split(dir, "/")
			if len(parts) > depth {
				parts = parts[:depth]
			}
			key = strings.Join(parts, "/")
		}
		buckets[key] = append(buckets[key], f)
	}
	return buckets
}

func hasDeeperDir(files []string, minDepth int) bool {
	for _, f := range files {
		dir := path.Dir(f)
		if dir == "." || dir == "" {
			continue
		}
		if len(strings.Split(dir, "/")) >= minDepth {
			return true
		}
	}
	return false
}

// CollectReviewTargetFiles returns the sorted, deduplicated repo-relative file list
// covered by prep (tracked files for non-diff modes; changed files for diff modes).
func (e *Engine) CollectReviewTargetFiles(ctx context.Context, prep *PreparedReview, opts ReviewPrepareOptions) ([]string, error) {
	if e == nil || prep == nil {
		return nil, fmt.Errorf("engine and prepared review are required")
	}
	useDiffScope := usesDiffReviewScope(prep.Mode, prep.BaseRef)
	pathspecs := buildGitReviewPathspecs(prep.CleanPaths, prep.ExcludePaths)

	if !useDiffScope {
		args := []string{"ls-files", "-z"}
		if len(pathspecs) > 0 {
			args = append(args, "--")
			args = append(args, pathspecs...)
		}
		out, err := e.runGitStrict(ctx, prep.ReviewWorkDir, opts.Git, args...)
		if err != nil {
			return nil, fmt.Errorf("list files for sharded review: %w", err)
		}
		files := splitNULNonEmpty(out)
		sort.Strings(files)
		return files, nil
	}

	seen := make(map[string]struct{})
	addNUL := func(raw string) {
		for _, item := range splitNULNonEmpty(raw) {
			seen[item] = struct{}{}
		}
	}

	if prep.ResolvedBase != "" {
		rangeSpec := prep.ResolvedBase + "..." + prep.ResolvedHead
		if !prep.Isolated {
			rangeSpec = prep.ResolvedBase + "...HEAD"
		}
		out, err := e.runGitDiffRangeStrict(ctx, prep.ReviewWorkDir, opts.Git, rangeSpec, []string{"--name-only", "-z"}, pathspecs)
		if err != nil {
			return nil, fmt.Errorf("list changed files for sharded diff review: %w", err)
		}
		addNUL(out)
	}
	hasHead := false
	if !prep.Isolated || prep.ResolvedBase == "" {
		hasHead = e.gitRefExists(ctx, prep.ReviewWorkDir, opts.Git, "HEAD", false)
	}
	if !prep.Isolated {
		if hasHead {
			diffArgs := []string{"diff", "--name-only", "-z", "HEAD"}
			if len(pathspecs) > 0 {
				diffArgs = append(diffArgs, "--")
				diffArgs = append(diffArgs, pathspecs...)
			}
			out, err := e.runGitStrict(ctx, prep.ReviewWorkDir, opts.Git, diffArgs...)
			if err != nil {
				return nil, fmt.Errorf("list uncommitted changed files for sharded diff review: %w", err)
			}
			addNUL(out)
		} else {
			//Why: On an unborn HEAD, include staged files so sharded diff review
			// does not silently omit staged changes when untracked files exist.
			cachedArgs := []string{"diff", "--cached", "--name-only", "-z"}
			if len(pathspecs) > 0 {
				cachedArgs = append(cachedArgs, "--")
				cachedArgs = append(cachedArgs, pathspecs...)
			}
			out, err := e.runGitStrict(ctx, prep.ReviewWorkDir, opts.Git, cachedArgs...)
			if err != nil {
				return nil, fmt.Errorf("list staged files for sharded diff review on unborn HEAD: %w", err)
			}
			addNUL(out)
		}
		//Why: collectChangeSummary includes untracked files via git status --short for
		// non-isolated diff reviews, so shard planning must include them too.
		untrackedArgs := []string{"ls-files", "--others", "--exclude-standard", "-z"}
		if len(pathspecs) > 0 {
			untrackedArgs = append(untrackedArgs, "--")
			untrackedArgs = append(untrackedArgs, pathspecs...)
		}
		out, err := e.runGitStrict(ctx, prep.ReviewWorkDir, opts.Git, untrackedArgs...)
		if err != nil {
			return nil, fmt.Errorf("list untracked files for sharded diff review: %w", err)
		}
		addNUL(out)
	}
	if len(seen) == 0 && prep.ResolvedBase == "" && hasHead {
		showArgs := []string{"show", "--name-only", "-z", "--format=", "-n", "1", "HEAD"}
		if len(pathspecs) > 0 {
			showArgs = append(showArgs, "--")
			showArgs = append(showArgs, pathspecs...)
		}
		out, err := e.runGitStrict(ctx, prep.ReviewWorkDir, opts.Git, showArgs...)
		if err != nil {
			return nil, fmt.Errorf("list latest commit files for sharded diff review: %w", err)
		}
		addNUL(out)
	}
	files := make([]string, 0, len(seen))
	for f := range seen {
		files = append(files, f)
	}
	sort.Strings(files)
	return files, nil
}

func splitNULNonEmpty(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "\x00")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Why: Discovered shard file names are literal repository paths; prefixing each with
// :(literal) prevents git from interpreting glob chars (*?[) or leading :(...) magic
// in filenames as pathspec expressions.
// Do NOT delegate to buildGitReviewPathspecs(nil, excludePaths) because that helper
// injects "." as a positive pathspec, and git OR-combines positive pathspecs (which
// would match the entire repository minus exclusions instead of only this shard).
// Why: Keep per-invocation git diff pathspec argv well under OS command-line limits
// (notably Windows' ~32 KiB CreateProcess cap) so large shards never fail argv exec.
const defaultShardPathspecArgvBytes = 16 * 1024

func (e *Engine) maxShardPathspecArgvBytes() int {
	if e != nil && e.shardPathspecArgvBytes > 0 {
		return e.shardPathspecArgvBytes
	}
	return defaultShardPathspecArgvBytes
}

func buildLiteralShardPathspecs(files, excludePaths []string) []string {
	specs := make([]string, 0, len(files)+len(excludePaths)+1)
	for _, f := range files {
		if f != "" {
			specs = append(specs, ":(literal)"+f)
		}
	}
	if len(specs) == 0 && len(excludePaths) > 0 {
		specs = append(specs, ".")
	}
	for _, ex := range excludePaths {
		if ex != "" {
			specs = append(specs, ":(exclude)"+ex)
		}
	}
	return specs
}

// Why: Partition large shard file lists into argv-bounded pathspec batches so git diff
// never exceeds OS argv limits while preserving :(literal) safety and :(exclude) rules.
func chunkLiteralShardPathspecs(files, excludePaths []string, maxArgvBytes int) [][]string {
	if maxArgvBytes <= 0 {
		maxArgvBytes = defaultShardPathspecArgvBytes
	}
	cleanFiles := make([]string, 0, len(files))
	for _, f := range files {
		if f != "" {
			cleanFiles = append(cleanFiles, f)
		}
	}
	if len(cleanFiles) == 0 {
		if len(excludePaths) == 0 {
			return nil
		}
		return [][]string{buildLiteralShardPathspecs(nil, excludePaths)}
	}
	excludeBytes := 0
	for _, ex := range excludePaths {
		if ex != "" {
			excludeBytes += len(":(exclude)") + len(ex) + 1
		}
	}
	var chunks [][]string
	batch := make([]string, 0, len(cleanFiles))
	batchBytes := excludeBytes
	for _, f := range cleanFiles {
		entryBytes := len(":(literal)") + len(f) + 1
		if len(batch) > 0 && batchBytes+entryBytes > maxArgvBytes {
			chunks = append(chunks, buildLiteralShardPathspecs(batch, excludePaths))
			batch = batch[:0]
			batchBytes = excludeBytes
		}
		batch = append(batch, f)
		batchBytes += entryBytes
	}
	if len(batch) > 0 {
		chunks = append(chunks, buildLiteralShardPathspecs(batch, excludePaths))
	}
	return chunks
}

func (e *Engine) collectShardDiffPatch(ctx context.Context, workDir string, gitHelper GitCommandHelper, resolvedBase, resolvedHead string, isolated bool, files, excludePaths []string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	chunks := chunkLiteralShardPathspecs(files, excludePaths, e.maxShardPathspecArgvBytes())
	if len(chunks) == 0 {
		return ""
	}
	var (
		parts     []string
		usedBytes int
		truncated bool
	)
	for idx, chunk := range chunks {
		if err := ctx.Err(); err != nil {
			truncated = true
			parts = append(parts, fmt.Sprintf("(diff patch stopped at chunk %d/%d: %s; inspect changed files with read/grep)", idx+1, len(chunks), BoundShardErrorMessage(err.Error(), 256)))
			break
		}
		remaining := maxBytes - usedBytes
		if remaining <= 0 {
			truncated = true
			break
		}
		chunkOut, chunkTruncated, err := e.collectDiffPatch(ctx, workDir, gitHelper, resolvedBase, resolvedHead, isolated, chunk, remaining)
		if err != nil {
			slog.Warn("sharded review diff patch chunk degraded", "chunk", idx+1, "total_chunks", len(chunks), "err", err)
			msg := fmt.Sprintf("(diff patch chunk %d/%d unavailable: %s; inspect changed files with read/grep)", idx+1, len(chunks), BoundShardErrorMessage(err.Error(), 256))
			parts = append(parts, msg)
			usedBytes += len(msg) + 1
			//Why: Charge error markers against maxBytes and stop promptly on cancellation
			// so failing chunks cannot grow patch output unboundedly or stall after cancel.
			if ctx.Err() != nil || usedBytes >= maxBytes {
				truncated = true
				break
			}
			continue
		}
		if strings.TrimSpace(chunkOut) == "" {
			continue
		}
		if chunkTruncated {
			truncated = true
		}
		parts = append(parts, chunkOut)
		usedBytes += len(chunkOut) + 1
	}
	combined := strings.Join(parts, "\n")
	if truncated || len(combined) > maxBytes {
		marker := "\n... [diff patch truncated; use read/grep to inspect remaining hunks]"
		if budget := maxBytes - len(marker); budget > 0 {
			combined = truncateUTF8Bytes(combined, budget) + marker
		} else {
			combined = truncateUTF8Bytes(combined, maxBytes)
		}
	}
	return combined
}

// PrepareShardReview builds a shard-scoped PreparedReview sharing base's checkout.
// Why: In diff mode we keep the global compact --stat summary so moved/refactored
// symbols in large-file splits are not misreported as missing, while scoping the
// unified diff patch strictly to the shard's files.
func (e *Engine) PrepareShardReview(ctx context.Context, base *PreparedReview, shard ReviewShard, opts ReviewPrepareOptions) *PreparedReview {
	useDiffScope := usesDiffReviewScope(base.Mode, base.BaseRef)

	safeMod := SanitizeModuleDisplay(shard.Module)
	var summary, diffPatch string
	if !useDiffScope {
		summary = fmt.Sprintf("Shard %d/%d module %q (%d files):\n%s",
			shard.Index, shard.Total, safeMod, len(shard.Files), formatBoundedShardFileList(shard.Files, maxChangeSummaryBytes))
	} else if len(shard.Files) > 0 {
		summary = base.ChangeSummary
		diffCtx, cancel := context.WithTimeout(ctx, diffPatchTimeout)
		diffPatch = e.collectShardDiffPatch(diffCtx, base.ReviewWorkDir, opts.Git, base.ResolvedBase, base.ResolvedHead, base.Isolated, shard.Files, base.ExcludePaths, e.reviewMaxDiffBytes())
		cancel()
	} else {
		summary = base.ChangeSummary
	}

	scopeHint := "Review only the files listed in this shard; use the global summary/read-only tools strictly for cross-module contract verification."
	if shard.Module == "." {
		scopeHint = "Review only the root-level files listed in this shard (do not descend into subdirectories covered by other module shards); use the global summary/read-only tools strictly for cross-module contract verification."
	}
	focus := fmt.Sprintf("[Shard %d/%d: module=%s] %s", shard.Index, shard.Total, safeMod, scopeHint)
	if base.Focus != "" {
		focus = base.Focus + " | " + focus
	}

	promptPaths := shard.Files
	if len(strings.Join(shard.Files, ", ")) > maxChangeSummaryBytes {
		//Why: Never fall back to "." (weakens root confinement) or shard.Module
		// (which can overlap nested auto-deepened module shards like a/b and a/b/c).
		promptPaths = boundShardPromptPaths(shard.Files, maxChangeSummaryBytes)
		if omitted := len(shard.Files) - len(promptPaths); omitted > 0 {
			focus += fmt.Sprintf(" (%d of %d shard files listed in Restricted Paths due to prompt budget)", len(promptPaths), len(shard.Files))
		}
	}
	//Why: Sanitize control chars (CR/LF/ESC) in prompt metadata paths so tracked
	// filenames cannot inject synthetic lines into `- Restricted Paths:`; raw
	// shard.Files continue to feed git :(literal) pathspecs unchanged.
	safePromptPaths := make([]string, len(promptPaths))
	for i, p := range promptPaths {
		safePromptPaths[i] = SanitizeModuleDisplay(p)
	}
	shardDocsOnly := base.Mode == ReviewModeArch && IsMarkdownOnlyTargets(shard.Files)
	prompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:              base.Mode,
		Template:          base.Template,
		Project:           base.Project,
		BaseRef:           base.BaseRef,
		HeadRef:           base.HeadRef,
		Isolated:          base.Isolated,
		DocsOnly:          shardDocsOnly,
		Paths:             safePromptPaths,
		ExcludePaths:      base.ExcludePaths,
		ExcludeCategories: base.ExcludeCategories,
		MinSeverity:       base.MinSeverity,
		Focus:             focus,
		ChangeSummary:     summary,
		DiffPatch:         diffPatch,
	})

	return &PreparedReview{
		Mode:          base.Mode,
		Project:       base.Project,
		RepoRoot:      base.RepoRoot,
		ReviewWorkDir: base.ReviewWorkDir,
		BaseRef:       base.BaseRef,
		HeadRef:       base.HeadRef,
		ResolvedBase:  base.ResolvedBase,
		ResolvedHead:  base.ResolvedHead,
		CleanPaths:    append([]string(nil), shard.Files...),
		Isolated:      base.Isolated,
		DocsOnly:      shardDocsOnly,
		ChangeSummary: summary,
		DiffPatch:     diffPatch,
		Prompt:        prompt,
		Cleanup:       func() {}, // base owns the shared worktree cleanup
	}
}

// Why: Bound root-shard Restricted Paths to maxBytes without ever degrading to ".".
func boundShardPromptPaths(files []string, maxBytes int) []string {
	if maxBytes <= 0 || len(files) == 0 {
		return files
	}
	out := make([]string, 0, len(files))
	total := 0
	for _, f := range files {
		add := len(f)
		if len(out) > 0 {
			add += 2 // ", "
		}
		if total+add > maxBytes {
			break
		}
		out = append(out, f)
		total += add
	}
	return out
}

// Why: Bound full-mode shard inventories strictly within maxBytes (accounting for the
// first path and the omission marker) so large modules cannot inflate the prompt.
func formatBoundedShardFileList(files []string, maxBytes int) string {
	if len(files) > 0 {
		safe := make([]string, len(files))
		for i, f := range files {
			safe[i] = SanitizeModuleDisplay(f)
		}
		files = safe
	}
	if maxBytes <= 0 || len(files) == 0 {
		return strings.Join(files, "\n")
	}
	full := strings.Join(files, "\n")
	if len(full) <= maxBytes {
		return full
	}
	formatMarker := func(omitted int) string {
		return fmt.Sprintf("... (%d more files omitted; use read-only tools to enumerate module contents)", omitted)
	}
	kept := make([]string, 0, len(files))
	bodyLen := 0
	for i, f := range files {
		sepLen := 0
		if len(kept) > 0 {
			sepLen = 1
		}
		remaining := len(files) - (i + 1)
		markerLen := 0
		if remaining > 0 {
			markerLen = 1 + len(formatMarker(remaining))
		}
		if bodyLen+sepLen+len(f)+markerLen > maxBytes {
			break
		}
		kept = append(kept, f)
		bodyLen += sepLen + len(f)
	}
	//Why: Breaking early can increase omitted across a decimal digit boundary (e.g. 9 -> 10),
	// growing the final marker by 1+ bytes; pop kept entries until body + marker fits strictly.
	for len(kept) > 0 {
		marker := formatMarker(len(files) - len(kept))
		if bodyLen+1+len(marker) <= maxBytes {
			return strings.Join(kept, "\n") + "\n" + marker
		}
		last := kept[len(kept)-1]
		kept = kept[:len(kept)-1]
		bodyLen -= len(last)
		if len(kept) > 0 {
			bodyLen-- // preceding newline
		}
	}
	marker := formatMarker(len(files))
	if len(marker) <= maxBytes {
		return marker
	}
	return marker[:maxBytes]
}

func isVerdictTokenByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// ParseReviewVerdict extracts APPROVE, REQUEST_CHANGES, COMMENT, or INCOMPLETE from review output.
// Why: Require a line-start verdict label (after optional markdown heading/list/bold
// markers) followed by a label separator (:, -, —, – or =) and anchor strictly to
// the immediate verdict token so prose mentioning "verdict" mid-sentence or trailing
// commentary (e.g. "**Verdict**: `APPROVE` — left a comment") cannot flip the verdict.
func ParseReviewVerdict(text string) string {
	var (
		inFence   bool
		fenceChar byte
		fenceLen  int
		found     string
	)
	for _, line := range strings.Split(text, "\n") {
		trimmedRaw := strings.TrimSpace(line)
		//Why: Ignore lines inside fenced code blocks so quoted review snippets or
		// test fixtures cannot spoof or conflict with the reviewer's actual verdict.
		if len(trimmedRaw) >= 3 && (trimmedRaw[0] == '`' || trimmedRaw[0] == '~') {
			ch := trimmedRaw[0]
			n := 0
			for n < len(trimmedRaw) && trimmedRaw[n] == ch {
				n++
			}
			if !inFence && n >= 3 {
				inFence, fenceChar, fenceLen = true, ch, n
				continue
			}
			if inFence && ch == fenceChar && n >= fenceLen && strings.TrimSpace(trimmedRaw[n:]) == "" {
				inFence = false
				continue
			}
		}
		if inFence {
			continue
		}
		upper := strings.ToUpper(trimmedRaw)
		trimmed := strings.TrimLeft(upper, "#-*+>_` \t")
		if !strings.HasPrefix(trimmed, "VERDICT") {
			continue
		}
		after := trimmed[len("VERDICT"):]
		if len(after) > 0 && isVerdictTokenByte(after[0]) {
			continue
		}
		after = strings.TrimLeft(after, "*_` \t")
		if after == "" || (!strings.HasPrefix(after, ":") && !strings.HasPrefix(after, "-") && !strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "—") && !strings.HasPrefix(after, "–")) {
			continue
		}
		//Why: Skip echoed prompt-template lines listing multiple verdict options
		// (e.g. "- **Verdict**: `APPROVE`, `REQUEST_CHANGES`, or `COMMENT`") while
		// still accepting trailing commentary like "`COMMENT` — will approve after fix".
		if countVerdictTokens(after) >= 3 || (countVerdictTokens(after) >= 2 && strings.Contains(after, " OR ")) {
			continue
		}
		start := 0
		for start < len(after) && !isVerdictTokenByte(after[start]) {
			start++
		}
		if start >= len(after) {
			continue
		}
		end := start
		for end < len(after) && isVerdictTokenByte(after[end]) {
			end++
		}
		tok := after[start:end]
		switch tok {
		case "REQUEST_CHANGES", "INCOMPLETE", "COMMENT", "APPROVE":
			//Why: Fail closed if conflicting verdicts appear outside fenced blocks so
			// an earlier quote or ambiguous output never silently reports APPROVE.
			if found != "" && found != tok {
				return "INCOMPLETE"
			}
			found = tok
		}
	}
	if found != "" {
		return found
	}
	return "UNKNOWN"
}

func countVerdictTokens(s string) int {
	seen := make(map[string]struct{}, 4)
	for i := 0; i < len(s); {
		if !isVerdictTokenByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isVerdictTokenByte(s[j]) {
			j++
		}
		switch s[i:j] {
		case "REQUEST_CHANGES", "INCOMPLETE", "COMMENT", "APPROVE":
			seen[s[i:j]] = struct{}{}
		}
		i = j
	}
	return len(seen)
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

// Why: Repository-controlled directory names may contain newlines, pipes, or backticks;
// strip/escape them before interpolating into markdown tables and section headings.
func sanitizeMarkdownModuleName(module string) string {
	var b strings.Builder
	b.Grow(len(module))
	for _, r := range module {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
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

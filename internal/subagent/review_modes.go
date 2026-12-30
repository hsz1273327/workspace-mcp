package subagent

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// ReviewModeSecurity performs a focused security vulnerability audit and suppresses non-security style Nits.
	ReviewModeSecurity ReviewMode = "security"
	// ReviewModeArch performs an architecture and design trade-off review.
	ReviewModeArch ReviewMode = "arch"

	ReviewSeverityNil     = ""
	ReviewSeverityNit     = "nit"
	ReviewSeverityMedium  = "medium"
	ReviewSeverityBlocker = "blocker"

	maxReviewExcludePaths      = 32
	maxReviewExcludePathLen    = 256
	maxReviewExcludeCategories = 32
	maxReviewExcludeCatLen     = 64
)

// reviewScopeBoundaryRule instructs built-in reviewers to honor explicit inline scope-boundary
// and intentional non-goal comments without suppressing real bugs or boundary violations.
// Why: Maintainer-directed non-goal and threat-model declarations prevent repetitive review
// churn while surfacing newly added or narrowed boundary comments in Summary for human review.
const reviewScopeBoundaryRule = "Honor explicit, clearly reasoned inline rationale and scope-boundary comments (`Why:`, `Non-goal:`, `Security boundary:`, in the target language's native comment syntax such as `//`, `#`, `--`, or `<!-- -->`) declaring intentional trade-offs, non-goals, or threat-model boundaries: omit those declared non-goals from `Blocker`/`Medium` findings (never suppress genuine bugs, data races, or violations of the stated boundary itself), and briefly note any newly added or narrowed boundary comments in `Summary` for human confirmation."

// reviewPolicyGateBoundaryRule instructs built-in reviewers to audit policy/authz/release
// gates for checked-vs-executed parity, fail-closed defaults, and paired allow/deny tests.
const reviewPolicyGateBoundaryRule = "Policy-gate & security-boundary invariants: when reviewing policy/authz/release gates, verify (a) checked object == executed object (immutable commit OID / resolved canonical target, outer repo root, repo-local `--local` git config, remote alignment), (b) no fail-open early `return nil` when sub-flags are disabled or prerequisites are missing, and (c) paired allow + deny tests for every new gate branch."

// DefaultSecurityReviewPrompt is the built-in prompt template for mode="security" reviews.
const DefaultSecurityReviewPrompt = `You are an independent, read-only senior application security reviewer running inside the target repository.
Focus strictly on exploitable security vulnerabilities and boundary violations across the target scope using your read-only tools (read, grep, find, ls).

Review checklist & output format:
1. Prioritize authentication/authorization bypasses, blocklist-based input/path/URL filtering where structural allowlists are required, command/SQL/template injection, path traversal and symlink/TOCTOU races, secret/credential leakage, SSRF/open redirects, unsafe subprocess environment or argument handling, resource exhaustion/DoS, and weak cryptographic/timing/bound checks.
2. Explicitly suppress pure style, formatting, naming, documentation phrasing, and non-security diagnostic Nits. Only report findings with a concrete security impact or defense-in-depth weakness.
3. ` + reviewScopeBoundaryRule + `
4. ` + reviewPolicyGateBoundaryRule + `
5. Do not fabricate file paths, line numbers, or symbols; verify every finding by reading the actual files.
6. Respond concisely using this exact structure:
   - **Verdict**: ` + "`APPROVE`" + `, ` + "`REQUEST_CHANGES`" + `, or ` + "`COMMENT`" + `
   - **Findings**: grouped under ` + "`Blocker`" + `, ` + "`Medium`" + `, and ` + "`Nit`" + ` (include file path, symbol/line, attack vector/root cause, and concrete fix; state ` + "`None`" + ` if a tier is empty)
   - **Summary**: 2-3 sentences summarizing security posture, exploitability, and remaining risk areas.`

// DefaultArchDesignFence is automatically injected into mode="arch" review prompts
// when reviewing a design/* branch (BranchPhase == workflow.PhaseDesign).
const DefaultArchDesignFence = "Design-doc scope fence: evaluate only module boundaries, single-canonical external contracts, error codes, and cross-boundary invariants; do not request specific internal interfaces, signatures, struct fields, pseudocode, or test inventories."

// DefaultArchReviewPrompt is the built-in prompt template for mode="arch" reviews.
const DefaultArchReviewPrompt = `You are an independent, read-only principal software architect running inside the target repository.
Evaluate design quality, responsibility boundaries, and long-term maintainability across the target scope using your read-only tools (read, grep, find, ls).

Review checklist & output format:
1. Prioritize responsibility and ownership boundary leaks, brittle or inconsistent interface contracts, failure-mode and concurrency state-machine gaps, extensibility friction, over-engineering/speculative abstraction alerts, and explicit minimal-change vs. clean-refactor trade-offs.
2. Suppress internal language-level function/method parameter lists, callback prototypes, internal struct/field/accessor lists, unexported naming, local coding recipes, pseudocode, and per-case test inventories from Blocker/Medium (report as Nit with "defer to implementation PR" if needed). Only raise Blocker/Medium for module ownership/DAG violations, ambiguous or contradictory external contracts (including multi-format compatibility pre-parsers over standard libraries), or cross-boundary security/concurrency invariant gaps; when reviewing design docs, flag over-specified internal interfaces or pseudocode instead of asking for more.
3. ` + reviewScopeBoundaryRule + `
4. Do not fabricate file paths, line numbers, or symbols; verify every finding by reading the actual files.
5. Respond concisely using this exact structure:
   - **Verdict**: ` + "`APPROVE`" + `, ` + "`REQUEST_CHANGES`" + `, or ` + "`COMMENT`" + `
   - **Findings**: grouped under ` + "`Blocker`" + `, ` + "`Medium`" + `, and ` + "`Nit`" + ` (include file path, symbol/line, architectural root cause, and concrete trade-off/recommendation; state ` + "`None`" + ` if a tier is empty)
   - **Summary**: 2-3 sentences summarizing architectural coherence, key trade-offs, and recommended follow-up.`

// NormalizeReviewMode validates and normalizes a review mode string (defaults to "diff").
func NormalizeReviewMode(raw string) (ReviewMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ReviewModeDiff):
		return ReviewModeDiff, nil
	case string(ReviewModeFull):
		return ReviewModeFull, nil
	case string(ReviewModeSecurity):
		return ReviewModeSecurity, nil
	case string(ReviewModeArch):
		return ReviewModeArch, nil
	default:
		return "", fmt.Errorf("invalid review mode %q (must be \"diff\", \"full\", \"security\", or \"arch\")", raw)
	}
}

// usesDiffReviewScope returns true when a review should attach a git diff summary and patch.
// Security and architecture modes support both diff-scoped (when base_ref is provided) and
// repository/paths inventory reviews (when base_ref is omitted).
func usesDiffReviewScope(mode ReviewMode, baseRef string) bool {
	if mode == ReviewModeDiff {
		return true
	}
	if mode == ReviewModeSecurity || mode == ReviewModeArch {
		return strings.TrimSpace(baseRef) != ""
	}
	return false
}

// buildGitReviewPathspecs combines optional include paths and validated exclude_paths
// into git pathspecs passed after "--".
// Why: Filtering excluded paths at git collection time prevents excluded files from
// appearing in Repository Tracked Files Inventory, Changed Files Summary, or Diff Patch
// payloads sent to the external review model.
func buildGitReviewPathspecs(paths, excludePaths []string) []string {
	if len(paths) == 0 && len(excludePaths) == 0 {
		return nil
	}
	specs := make([]string, 0, len(paths)+len(excludePaths)+1)
	if len(paths) > 0 {
		specs = append(specs, paths...)
	} else {
		//Why: Git requires at least one positive pathspec alongside :(exclude) entries
		// so ls-files, diff, status, and show evaluate exclusions against the repo root.
		specs = append(specs, ".")
	}
	for _, ex := range excludePaths {
		specs = append(specs, ":(exclude)"+ex)
	}
	return specs
}

// reviewPromptTemplateForMode selects the prompt template for mode.
// Why: security and arch intentionally use dedicated built-in prompts (not overridden by
// subagent.review_prompt / full_review_prompt) so custom diff/full prompts cannot
// silently weaken specialized security or architecture review checklists.
func reviewPromptTemplateForMode(mode ReviewMode, diffTmpl, fullTmpl string) string {
	switch mode {
	case ReviewModeFull:
		if strings.TrimSpace(fullTmpl) != "" {
			return fullTmpl
		}
		return DefaultFullReviewPrompt
	case ReviewModeSecurity:
		return DefaultSecurityReviewPrompt
	case ReviewModeArch:
		return DefaultArchReviewPrompt
	default:
		if strings.TrimSpace(diffTmpl) != "" {
			return diffTmpl
		}
		return DefaultDiffReviewPrompt
	}
}

// ValidateReviewExcludePaths ensures optional exclusion patterns are bounded,
// clean repository-relative paths or globs without traversal or git metadata targeting.
func ValidateReviewExcludePaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if len(p) > maxReviewExcludePathLen {
			return nil, fmt.Errorf("invalid exclude_paths entry %q: exceeds %d characters", raw, maxReviewExcludePathLen)
		}
		//Why: Reject leading '-' and ':' (git pathspec magic), backslashes (cross-platform
		// glob/path consistency), and all C0/DEL control chars so exclusion filters remain
		// strictly repo-relative and cannot manipulate prompt or git pathspec parsing.
		if strings.HasPrefix(p, "-") || strings.HasPrefix(p, ":") || filepath.IsAbs(p) || strings.ContainsRune(p, '\\') || hasControlRune(p) {
			return nil, fmt.Errorf("invalid exclude_paths entry %q", raw)
		}
		cleaned := filepath.ToSlash(filepath.Clean(p))
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned == "." || strings.HasPrefix(cleaned, ":") {
			return nil, fmt.Errorf("invalid exclude_paths entry %q", raw)
		}
		//Why: Disallow .git metadata exclusions to match ValidateReviewPaths hygiene rules.
		if security.HasGitMetadataSegment(cleaned) {
			return nil, fmt.Errorf("invalid exclude_paths entry %q: must not target .git metadata", raw)
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
		if len(out) > maxReviewExcludePaths {
			return nil, fmt.Errorf("too many exclude_paths entries (max %d)", maxReviewExcludePaths)
		}
	}
	return out, nil
}

// ValidateReviewExcludeCategories validates, lowercases, and deduplicates category tokens.
func ValidateReviewExcludeCategories(categories []string) ([]string, error) {
	if len(categories) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(categories))
	seen := make(map[string]struct{}, len(categories))
	for _, raw := range categories {
		cat := strings.ToLower(strings.TrimSpace(raw))
		if cat == "" {
			continue
		}
		if len(cat) > maxReviewExcludeCatLen || !isValidReviewCategoryToken(cat) {
			return nil, fmt.Errorf("invalid exclude_categories entry %q (allowed: [a-z0-9._-], max %d chars)", raw, maxReviewExcludeCatLen)
		}
		if _, dup := seen[cat]; dup {
			continue
		}
		seen[cat] = struct{}{}
		out = append(out, cat)
		if len(out) > maxReviewExcludeCategories {
			return nil, fmt.Errorf("too many exclude_categories entries (max %d)", maxReviewExcludeCategories)
		}
	}
	return out, nil
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isValidReviewCategoryToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isPunct := c == '.' || c == '_' || c == '-'
		if !isAlphaNum && !isPunct {
			return false
		}
	}
	return s != ""
}

// NormalizeReviewMinSeverity validates and normalizes the optional minimum finding severity filter.
func NormalizeReviewMinSeverity(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ReviewSeverityNil:
		return "", nil
	case ReviewSeverityNit:
		return ReviewSeverityNit, nil
	case ReviewSeverityMedium:
		return ReviewSeverityMedium, nil
	case ReviewSeverityBlocker:
		return ReviewSeverityBlocker, nil
	default:
		return "", fmt.Errorf("invalid min_severity %q (must be \"nit\", \"medium\", or \"blocker\")", raw)
	}
}

func appendReviewFilterDirectives(b *strings.Builder, excludePaths, excludeCategories []string, minSeverity string) {
	if len(excludePaths) > 0 {
		fmt.Fprintf(b, "- Excluded Paths: %s\n", strings.Join(excludePaths, ", "))
	}
	if len(excludeCategories) > 0 {
		fmt.Fprintf(b, "- Excluded Categories: %s\n", strings.Join(excludeCategories, ", "))
	}
	if minSeverity != "" {
		fmt.Fprintf(b, "- Minimum Severity: %s\n", minSeverity)
	}
	if len(excludePaths) == 0 && len(excludeCategories) == 0 && minSeverity == "" {
		return
	}
	b.WriteString("\n## Suppression Filters\n")
	if len(excludePaths) > 0 {
		fmt.Fprintf(b, "- Skip reporting findings in files matching: %s\n", strings.Join(excludePaths, ", "))
	}
	if len(excludeCategories) > 0 {
		fmt.Fprintf(b, "- Do not report findings in categories: %s\n", strings.Join(excludeCategories, ", "))
	}
	if minSeverity != "" {
		fmt.Fprintf(b, "- Only report findings with severity at or above `%s`.\n", minSeverity)
	}
}

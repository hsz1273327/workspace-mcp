package workflow

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

const (
	// MaxDesignDocs bounds the number of docs/design/*.md filenames surfaced in
	// progressive-disclosure guidance so responses stay compact.
	MaxDesignDocs = 10
	// MaxDesignDocNameLen bounds individual docs/design/*.md filename length so
	// adversarial filenames cannot bloat workflow_guidance responses.
	MaxDesignDocNameLen = 128
)

// BranchPhase identifies the workflow lifecycle phase for a Git branch.
type BranchPhase string

// BranchAction identifies the Git branch transition action for workflow guidance.
type BranchAction string

// ConfirmationMode controls whether branch_create workflow_guidance instructs
// agents to pause for Owner confirmation or proceed autonomously under the
// frozen design contract. Immutable hard gates never degrade in any mode.
type ConfirmationMode string

const (
	// ConfirmationModeOwnerCheck pauses on branch_create for managed branches to
	// confirm scope, constraints, or repro context with the Owner before editing.
	ConfirmationModeOwnerCheck ConfirmationMode = "owner_check"
	// ConfirmationModeAutoRun proceeds under the frozen design contract on non-design
	// branches, pausing only on contradictions or missing critical info.
	ConfirmationModeAutoRun ConfirmationMode = "auto_run"
)

const (
	// ActionBranchCreate covers creating and checking out a new branch (git_workflow branch_create).
	ActionBranchCreate BranchAction = "branch_create"
	// ActionBranchSwitch covers switching to an existing branch (git_workflow switch).
	ActionBranchSwitch BranchAction = "switch"
)

// BranchGuidanceTemplates separates one-time branch initialization copy (OnCreate)
// from recurring branch working rules (OnSwitch).
type BranchGuidanceTemplates struct {
	OnCreate string
	OnSwitch string
}

const (
	// PhaseUnknown indicates a branch outside the managed workflow prefixes.
	PhaseUnknown BranchPhase = ""
	// PhaseDesign covers milestone kickoff calibration branches (design/*).
	PhaseDesign BranchPhase = "design"
	// PhaseFeature covers issue-level feature development branches (feature/*).
	PhaseFeature BranchPhase = "feature"
	// PhaseFix covers issue-level bug-fix branches (fix/*).
	PhaseFix BranchPhase = "fix"
	// PhaseReview covers milestone closing audit branches (review/*).
	PhaseReview BranchPhase = "review"
	// PhaseDoc covers documentation-only branches (doc/*).
	PhaseDoc BranchPhase = "doc"
	// PhaseAssets covers asset-governance branches (assets/*).
	PhaseAssets BranchPhase = "assets"
)

const (
	// DesignBranchCreateGuidance is the Owner-approved one-time initialization
	// soft-guardrail emitted on git_workflow(action="branch_create") for design/* branches.
	DesignBranchCreateGuidance = "Design init: survey code drift, run focused requirement-alignment interrogation (1 round, max 1 follow-up) with the Owner to lock milestone goals and a single canonical external contract, then split orthogonal issues (<=2 coupled modules each) and draft a <=25 KiB delta doc."
	// DesignBranchSwitchGuidance is the Owner-approved recurring rule soft-guardrail
	// emitted on git_workflow(action="switch") for design/* branches.
	DesignBranchSwitchGuidance = "Design rules: edit no production code; stay at architecture level—no implementation details, no pseudocode, and omit specific internal interfaces/signatures unless strictly necessary; keep a single canonical external contract (no dual-format glue); log impl-level review comments as Deferred-to-Issue #<id>; archive the frozen contract to the design issue before closing."
	// FeatureBranchCreateGuidance is the Owner-approved one-time initialization
	// soft-guardrail emitted on git_workflow(action="branch_create") for feature/* branches.
	FeatureBranchCreateGuidance = "Feature init: read the linked issue and any listed design docs; check requirements, edge cases, the single canonical external contract, and technical choices against the frozen contract; keep scope to one issue."
	// FeatureBranchSwitchGuidance is the Owner-approved recurring rule soft-guardrail
	// emitted on git_workflow(action="switch") for feature/* branches.
	FeatureBranchSwitchGuidance = "Feature rules: prefer stdlib > stable third-party library > hand-rolled (no unannotated standard-format parsers, unmotivated micro-opts, or multi-format glue); use structural allowlists (not blocklists) and explicit state machines for complex lifecycles; keep files <=600 LOC / functions <=100 LOC, add native-syntax Why: comments for non-obvious choices, and obtain explicit Owner approval before adding exemption/trade-off Why: comments (never self-add); sync bilingual docs, run static/lint/test checks (including race/concurrency checks where supported) before review, and wait for Owner approval before merge."
	// FixBranchCreateGuidance is the Owner-approved one-time initialization
	// soft-guardrail emitted on git_workflow(action="branch_create") for fix/* branches.
	FixBranchCreateGuidance = "Fix init: read the linked issue and any listed design docs; reproduce the root cause, add a minimal failing regression test first, and avoid opportunistic refactors."
	// FixBranchSwitchGuidance is the Owner-approved recurring rule soft-guardrail
	// emitted on git_workflow(action="switch") for fix/* branches.
	FixBranchSwitchGuidance = "Fix rules: fix the root cause (not symptoms); keep changes minimal to the bug with no opportunistic refactors; prefer stdlib > stable third-party library > hand-rolled and structural allowlists over blocklists; add native-syntax Why: comments for non-obvious choices, and obtain explicit Owner approval before adding exemption/trade-off Why: comments (never self-add); sync bilingual docs if behavior changes, run static/lint/test checks (including race/concurrency checks where supported) before review, and wait for Owner approval before merge."
	// ReviewBranchCreateGuidance is the Owner-approved one-time initialization
	// soft-guardrail emitted on git_workflow(action="branch_create") for review/* branches.
	ReviewBranchCreateGuidance = "Review init: read the frozen docs/design/*.md contract and milestone issues; run independent full/arch/security audits (use serial_modules for full-repo audits) to verify architecture integrity, zero unaddressed blockers, and no overdue hotfix backfill debt."
	// ReviewBranchSwitchGuidance is the Owner-approved recurring rule soft-guardrail
	// emitted on git_workflow(action="switch") for review/* branches.
	ReviewBranchSwitchGuidance = "Review rules: only after explicit Owner approval may you pause to split a finding into a new issue + branch, merge it to master, then switch back to resume—keep this review/ branch (do not delete it), merge --no-ff master (no rebase), and re-audit on the latest SHA (new commits invalidate prior verdicts); use serial_modules=true for full-repo audits (or >1500 LOC multi-subsystem diffs), single-pass for focused diffs or scoped R2+ medium+ re-reviews; triage via four-way disposition (fix lightweight in place; split heavy non-arch into a standalone issue only with explicit Owner approval; defer arch to next design/; document unfixable limits); before closing, scan lessons, delete retired docs/design/*.md, sync bilingual Release Notes, and wait for Owner approval before merge or release."
	// AssetsBranchCreateGuidance is the Owner-approved one-time initialization
	// soft-guardrail emitted on git_workflow(action="branch_create") for assets/* branches.
	AssetsBranchCreateGuidance = "Assets init: scope target assets, canonical IDs, paths, format specs, licensing/provenance, and external staging space (wip/ready); iterate candidates using sideloaded or DevContainer tools, preview and shortlist to external storage, and keep this branch free of unrelated business code."
	// DocBranchCreateGuidance is the Owner-approved one-time initialization
	// soft-guardrail emitted on git_workflow(action="branch_create") for doc/* branches.
	DocBranchCreateGuidance = "Doc init: read the linked issue and verify current code/config behavior first; identify target docs, paired bilingual files, and language switchers in scope; keep this branch strictly documentation-only (no production code or code-comment edits)."
	// DocBranchSwitchGuidance is the Owner-approved recurring rule soft-guardrail
	// emitted on git_workflow(action="switch") for doc/* branches.
	DocBranchSwitchGuidance = "Doc rules: document only already-landed behavior verified against current code and example configs; edit no production code or code comments (split any discovered code bugs or missing features to fix/ or feature/); keep paired bilingual docs, language switchers, and links in sync; verify git diff --name-only touches docs only, pass [docs] parity check (plus diff review, arch review for architecture-overview docs, or Owner [signoff] as applicable), and wait for Owner approval before merge."
	// AssetsBranchSwitchGuidance is the Owner-approved recurring rule soft-guardrail
	// emitted on git_workflow(action="switch") for assets/* branches.
	AssetsBranchSwitchGuidance = "Assets rules: generate/edit candidates in external staging (save provenance metadata there), compare via side-by-side previews when available for Owner selection, then normalize and commit only final runtime assets plus declarative manifest/registry mappings (no WIP, A/B variants, or unrelated code); verify binary protection (.gitattributes), integrity and runtime load/smoke checks plus visual/audio sanity checks, record Owner [signoff] before merge; split loader bugs/missing code to fix/ or feature/, and run diff review if code/scripts changed."
	// ArchReviewGuidanceGeneral is the Owner-approved opt-in workflow_guidance
	// returned for general mode="arch" reviews.
	ArchReviewGuidanceGeneral = "Arch review: fix module ownership, single-canonical external contract (no ambiguous multi-format glue), and cross-boundary invariant issues; defer internal style or implementation nits to follow-up issues."
	// ArchReviewGuidanceDesign is the Owner-approved opt-in workflow_guidance
	// returned for mode="arch" reviews on design/* branches.
	ArchReviewGuidanceDesign = "Design-doc arch review: stay at architecture level—no implementation details, no pseudocode, and omit specific internal interfaces unless strictly required; fix only external contracts and cross-boundary invariants, and log impl-level comments as Deferred-to-Issue #<id>."
	// FullReviewGuidanceGeneral is the Owner-approved opt-in workflow_guidance
	// returned for general mode="full" reviews.
	FullReviewGuidanceGeneral = "Full audit: fix blockers in place and re-verify on the latest commit SHA; defer architectural rework to the next design/ window and disclose known limits in docs/Release Notes; never auto-merge without Owner approval."
	// FullReviewGuidanceClosure is the Owner-approved opt-in workflow_guidance
	// returned for mode="full" reviews on review/* branches.
	FullReviewGuidanceClosure = "Milestone review closure: triage via four-way disposition (fix lightweight in place; for heavier findings, only after explicit Owner approval may you pause and split a finding into a standalone issue + branch—keep this review/ branch, do not delete it—merge to master, then merge --no-ff master back and resume; defer arch to next design/; document unfixable limits); re-verify latest SHA, scan lessons, delete retired docs/design/*.md, sync bilingual Release Notes, and wait for Owner approval before merge or release."
	// ReviewLessonReminderGuidance is the Owner-approved opt-in soft reminder
	// emitted every Nth diff/full review round on the same branch.
	ReviewLessonReminderGuidance = "Review cycle checkpoint: this branch has reached multiple diff/full review rounds—pause to categorize recurring defect root causes and, if a generalized guardrail lesson emerges, record it via your lesson/guardrail intake workflow."
	// DesignConfirmationPolicy is injected on design/* branch_create in all modes.
	DesignConfirmationPolicy = "Confirmation policy (owner_check, locked for design/): always run requirement-alignment interrogation with the Owner and wait for explicit Owner confirmation before freezing the design contract or splitting issues."
	// ConfirmationPolicyOwnerCheck is injected on branch_create for feature/fix/doc/assets
	// branches when confirmation_mode is owner_check.
	ConfirmationPolicyOwnerCheck = "Confirmation policy (owner_check): before coding or editing files, pause to confirm scope, ambiguous requirements, technical preferences, key constraints, or reproduction context with the Owner and wait for their reply."
	// ConfirmationPolicyAutoRun is injected on branch_create for feature/fix/doc/assets
	// branches when confirmation_mode is auto_run.
	ConfirmationPolicyAutoRun = "Confirmation policy (auto_run): pause to ask the Owner only if the linked issue or frozen design contract has contradictions or missing critical info; otherwise proceed autonomously under the frozen contract (immutable hard gates—Owner approval before merge, release, splitting review/ findings into standalone issues, or adding exemption/trade-off Why: comments—still apply)."
)

// defaultBranchGuidance holds built-in, Owner-approved per-branch soft-guardrail
// copy. Each branch prefix is registered in its own dedicated issue after wording
// and length review so unapproved text never pollutes agent context.
//
// Why: Branch creation runs once per branch (initialization checklist) while switch
// may run repeatedly (ongoing rules), so templates split OnCreate vs OnSwitch per phase.
var defaultBranchGuidance = map[BranchPhase]BranchGuidanceTemplates{
	PhaseDesign: {
		OnCreate: DesignBranchCreateGuidance,
		OnSwitch: DesignBranchSwitchGuidance,
	},
	PhaseFeature: {
		OnCreate: FeatureBranchCreateGuidance,
		OnSwitch: FeatureBranchSwitchGuidance,
	},
	PhaseFix: {
		OnCreate: FixBranchCreateGuidance,
		OnSwitch: FixBranchSwitchGuidance,
	},
	PhaseReview: {
		OnCreate: ReviewBranchCreateGuidance,
		OnSwitch: ReviewBranchSwitchGuidance,
	},
	PhaseDoc: {
		OnCreate: DocBranchCreateGuidance,
		OnSwitch: DocBranchSwitchGuidance,
	},
	PhaseAssets: {
		OnCreate: AssetsBranchCreateGuidance,
		OnSwitch: AssetsBranchSwitchGuidance,
	},
}

// ParseConfirmationMode parses a configured confirmation mode string
// (case-insensitive, trimmed) into a canonical ConfirmationMode.
// Returns ("", false) for empty or unknown values.
func ParseConfirmationMode(raw string) (ConfirmationMode, bool) {
	switch ConfirmationMode(strings.ToLower(strings.TrimSpace(raw))) {
	case ConfirmationModeOwnerCheck:
		return ConfirmationModeOwnerCheck, true
	case ConfirmationModeAutoRun:
		return ConfirmationModeAutoRun, true
	default:
		return "", false
	}
}

// NormalizeConfirmationMode returns the canonical ConfirmationMode for raw,
// failing safe to ConfirmationModeOwnerCheck when empty or unrecognized.
func NormalizeConfirmationMode(raw string) ConfirmationMode {
	if mode, ok := ParseConfirmationMode(raw); ok {
		return mode
	}
	return ConfirmationModeOwnerCheck
}

func confirmationPolicyForPhase(phase BranchPhase, mode ConfirmationMode) string {
	effective := NormalizeConfirmationMode(string(mode))
	switch phase {
	case PhaseDesign:
		// Why: design/* locks milestone scope and external contracts before any
		// implementation begins, so it remains hard-locked to owner_check even
		// when confirmation_mode is set to auto_run.
		return DesignConfirmationPolicy
	case PhaseFeature, PhaseFix, PhaseDoc, PhaseAssets:
		if effective == ConfirmationModeAutoRun {
			return ConfirmationPolicyAutoRun
		}
		return ConfirmationPolicyOwnerCheck
	default:
		return ""
	}
}

// ClassifyBranch maps a Git branch name to its workflow phase using exact
// canonical lowercase prefixes with a non-empty slug suffix.
func ClassifyBranch(branch string) BranchPhase {
	b := strings.TrimSpace(branch)
	switch {
	case hasNonEmptySuffix(b, "design/"):
		return PhaseDesign
	case hasNonEmptySuffix(b, "feature/"):
		return PhaseFeature
	case hasNonEmptySuffix(b, "fix/"):
		return PhaseFix
	case hasNonEmptySuffix(b, "review/"):
		return PhaseReview
	case hasNonEmptySuffix(b, "doc/"):
		return PhaseDoc
	case hasNonEmptySuffix(b, "assets/"):
		return PhaseAssets
	default:
		return PhaseUnknown
	}
}

// NormalizeBranchRef strips common Git branch ref prefixes (refs/heads/,
// refs/remotes/origin/, origin/) and returns a canonical branch name.
// Non-branch refs such as empty strings, "HEAD", tags, rev expressions
// (containing ~, ^, :, .., or @{), or raw commit SHAs return "".
// Why: Stripping "origin/" and rejecting 7-64 hex-only strings is an intentional
// heuristic trade-off for common branch naming: it normalizes remote-tracking refs
// without querying Git while preventing detached/raw commit SHAs (both SHA-1 and
// SHA-256) from polluting per-branch counters (pure 7-64 hex branch names like
// "deadbeef" fail closed).
func NormalizeBranchRef(ref string) string {
	r := strings.TrimSpace(ref)
	if r == "" || strings.EqualFold(r, "HEAD") || strings.HasPrefix(r, "refs/tags/") {
		return ""
	}
	switch {
	case strings.HasPrefix(r, "refs/heads/"):
		r = strings.TrimPrefix(r, "refs/heads/")
	case strings.HasPrefix(r, "refs/remotes/origin/"):
		r = strings.TrimPrefix(r, "refs/remotes/origin/")
	case strings.HasPrefix(r, "origin/"):
		r = strings.TrimPrefix(r, "origin/")
	}
	if r == "" || strings.EqualFold(r, "HEAD") || strings.HasPrefix(r, "refs/") {
		return ""
	}
	if strings.ContainsAny(r, "~^:") || strings.Contains(r, "..") || strings.Contains(r, "@{") {
		return ""
	}
	if isLikelyHexSHA(r) {
		return ""
	}
	return r
}

func isLikelyHexSHA(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// ClassifyBranchRef maps a Git branch name or common branch ref
// (e.g. "design/v0.6.0", "refs/heads/design/v0.6.0", "origin/design/v0.6.0",
// "refs/remotes/origin/design/v0.6.0") to its workflow phase. Non-branch refs
// such as tags, raw commit SHAs, or "HEAD" return PhaseUnknown.
func ClassifyBranchRef(ref string) BranchPhase {
	return ClassifyBranch(NormalizeBranchRef(ref))
}

func hasNonEmptySuffix(s, prefix string) bool {
	return strings.HasPrefix(s, prefix) && len(s) > len(prefix)
}

func phaseIncludesDesignDocs(phase BranchPhase) bool {
	switch phase {
	case PhaseDesign, PhaseFeature, PhaseFix, PhaseReview:
		return true
	default:
		return false
	}
}

func isSafeDesignDocName(name string) bool {
	if len(name) == 0 || len(name) > MaxDesignDocNameLen {
		return false
	}
	if strings.HasPrefix(name, " ") || strings.HasSuffix(name, " ") || strings.Contains(name, "  ") || strings.Contains(name, "..") {
		return false
	}
	//Why: Use a strict structural allowlist (ASCII letters/digits, '.', '_', '-',
	// and single interior spaces) instead of a punctuation blocklist so untrusted
	// repository filenames cannot smuggle prompt-injection punctuation or markup.
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != '-' && c != ' ' {
			return false
		}
	}
	return true
}

// insertTopDesignDoc maintains a lexicographically sorted slice of at most limit
// filenames so DiscoverDesignDocs uses O(limit) memory while scanning all entries.
func insertTopDesignDoc(top []string, name string, limit int) []string {
	if limit <= 0 {
		return top
	}
	idx := sort.SearchStrings(top, name)
	if idx >= limit {
		return top
	}
	if len(top) < limit {
		top = append(top, "")
	}
	copy(top[idx+1:], top[idx:])
	top[idx] = name
	return top
}

// maxDesignDocScanEntries bounds total directory entries scanned by
// DiscoverDesignDocs so an adversarial docs/design directory cannot stall
// synchronous branch operations while holding the repository write lock.
const maxDesignDocScanEntries = 2048

// DiscoverDesignDocs returns a bounded, lexicographically sorted list of regular
// non-hidden *.md filenames directly under <repoRoot>/docs/design (filenames
// only, never file contents), plus the count of qualifying files observed within
// the best-effort maxDesignDocScanEntries scan cap.
//
// Why: Reuses safefs.OpenPinnedRoot + safefs.OpenPinnedSubdirNoCreate so each
// path segment is inode-pinned (closing symlink-swap TOCTOU even within
// repoRoot), and silently returns empty when docs/design is absent or
// unreadable so branch transitions never fail.
func DiscoverDesignDocs(repoRoot string) ([]string, int) {
	top, total, _ := discoverDesignDocsBounded(repoRoot)
	return top, total
}

func discoverDesignDocsBounded(repoRoot string) ([]string, int, bool) {
	rootDir := strings.TrimSpace(repoRoot)
	if rootDir == "" {
		return nil, 0, false
	}
	repoPinned, _, err := safefs.OpenPinnedRoot(rootDir)
	if err != nil {
		return nil, 0, false
	}
	defer func() { _ = repoPinned.Close() }()

	designRoot, err := safefs.OpenPinnedSubdirNoCreate(repoPinned, "docs/design")
	if err != nil {
		return nil, 0, false
	}
	defer func() { _ = designRoot.Close() }()

	dir, err := designRoot.Open(".")
	if err != nil {
		return nil, 0, false
	}
	defer func() { _ = dir.Close() }()

	//Why: Stream entries in bounded chunks keeping only the lexicographically
	// smallest MaxDesignDocs names in O(MaxDesignDocs) RAM. Stop after
	// maxDesignDocScanEntries and report truncated=true so callers never render
	// a misleading exact total when a directory exceeds the scan budget.
	const readChunkSize = 64
	top := make([]string, 0, MaxDesignDocs)
	total := 0
	scanned := 0
	truncated := false
	for {
		entries, readErr := dir.ReadDir(readChunkSize)
		for _, entry := range entries {
			if scanned >= maxDesignDocScanEntries {
				truncated = true
				break
			}
			scanned++
			name := entry.Name()
			if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".md") {
				continue
			}
			if !isSafeDesignDocName(name) {
				continue
			}
			if entry.Type()&fs.ModeSymlink != 0 || entry.IsDir() {
				continue
			}
			//Why: Re-verify against the pinned docs/design root in case the
			// filesystem reports unknown entry.Type(), rejecting symlinks,
			// directories, FIFOs, and device nodes without re-resolving parents.
			info, statErr := designRoot.Lstat(name)
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			total++
			top = insertTopDesignDoc(top, name, MaxDesignDocs)
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			truncated = true
			break
		}
		if truncated || errors.Is(readErr, io.EOF) || len(entries) == 0 {
			break
		}
	}
	return top, total, truncated
}

// BuildBranchGuidance renders built-in progressive-disclosure guidance for
// workflow branch transitions, enriched with discovered docs/design/*.md
// filenames on design/feature/fix/review branches when present.
func BuildBranchGuidance(branch, repoRoot string) string {
	return BuildBranchGuidanceForAction(branch, ActionBranchSwitch, repoRoot)
}

// BuildBranchGuidanceForAction renders built-in progressive-disclosure guidance
// for a specific branch transition action (branch_create vs switch), enriched with
// discovered docs/design/*.md filenames on design/feature/fix/review branches.
// Uses the fail-safe owner_check confirmation mode.
func BuildBranchGuidanceForAction(branch string, action BranchAction, repoRoot string) string {
	return BuildBranchGuidanceForActionWithMode(branch, action, repoRoot, ConfirmationModeOwnerCheck)
}

// BuildBranchGuidanceForActionWithMode renders built-in progressive-disclosure
// guidance for a specific branch transition action using the requested
// ConfirmationMode (failing safe to owner_check when empty or unrecognized).
func BuildBranchGuidanceForActionWithMode(branch string, action BranchAction, repoRoot string, mode ConfirmationMode) string {
	return buildBranchGuidance(branch, action, repoRoot, defaultBranchGuidance, mode, true)
}

// BuildBranchGuidanceWithTemplates renders branch guidance using the supplied
// per-phase template table plus bounded docs/design/*.md filename discovery.
func BuildBranchGuidanceWithTemplates(branch, repoRoot string, templates map[BranchPhase]string) string {
	mapped := make(map[BranchPhase]BranchGuidanceTemplates, len(templates))
	for phase, text := range templates {
		mapped[phase] = BranchGuidanceTemplates{OnSwitch: text}
	}
	return BuildBranchGuidanceForActionWithTemplates(branch, ActionBranchSwitch, repoRoot, mapped)
}

// BuildBranchGuidanceForActionWithTemplates renders action-specific branch guidance
// using the supplied per-phase OnCreate/OnSwitch table plus bounded docs/design/*.md
// filename discovery. Unknown actions fail closed to empty output.
// On ActionBranchCreate, both OnCreate and OnSwitch are composed (deduplicated if
// identical) because git_workflow(action="branch_create") checks out the new branch
// immediately; ActionBranchSwitch emits OnSwitch only.
func BuildBranchGuidanceForActionWithTemplates(branch string, action BranchAction, repoRoot string, templates map[BranchPhase]BranchGuidanceTemplates) string {
	return buildBranchGuidance(branch, action, repoRoot, templates, "", false)
}

func buildBranchGuidance(branch string, action BranchAction, repoRoot string, templates map[BranchPhase]BranchGuidanceTemplates, mode ConfirmationMode, includeConfirmationPolicy bool) string {
	if action != ActionBranchCreate && action != ActionBranchSwitch {
		return ""
	}
	phase := ClassifyBranch(branch)
	if phase == PhaseUnknown {
		return ""
	}
	var parts []string
	if tpl, ok := templates[phase]; ok {
		if action == ActionBranchCreate {
			// Why: git_workflow(action="branch_create") runs `git checkout -b`, creating and
			// immediately switching into the new branch in one step, so agents do not issue a
			// follow-up `switch` call and need both one-time OnCreate init copy and ongoing
			// OnSwitch working rules in the same response (deduplicating when identical).
			onCreate := strings.TrimSpace(tpl.OnCreate)
			onSwitch := strings.TrimSpace(tpl.OnSwitch)
			if onCreate != "" {
				parts = append(parts, onCreate)
			}
			if includeConfirmationPolicy {
				if policy := confirmationPolicyForPhase(phase, mode); policy != "" {
					parts = append(parts, policy)
				}
			}
			if onSwitch != "" && onSwitch != onCreate {
				parts = append(parts, onSwitch)
			}
		} else {
			if onSwitch := strings.TrimSpace(tpl.OnSwitch); onSwitch != "" {
				parts = append(parts, onSwitch)
			}
		}
	}
	if phaseIncludesDesignDocs(phase) {
		docs, total, truncated := discoverDesignDocsBounded(repoRoot)
		if len(docs) > 0 {
			if truncated {
				parts = append(parts, fmt.Sprintf("Design docs (%d/%d+): %s.", len(docs), total, strings.Join(docs, ", ")))
			} else if total > len(docs) {
				parts = append(parts, fmt.Sprintf("Design docs (%d/%d): %s.", len(docs), total, strings.Join(docs, ", ")))
			} else {
				parts = append(parts, fmt.Sprintf("Design docs: %s.", strings.Join(docs, ", ")))
			}
		}
	}
	return strings.Join(parts, " ")
}

// BuildArchReviewGuidance returns the opt-in read-only workflow_guidance copy
// for mode="arch" reviews, selecting the stricter design-doc reminder on
// design/* branches and the general architecture reminder for all other phases.
func BuildArchReviewGuidance(phase BranchPhase) string {
	switch phase {
	case PhaseDesign:
		return ArchReviewGuidanceDesign
	default:
		return ArchReviewGuidanceGeneral
	}
}

// BuildFullReviewGuidance returns the opt-in read-only workflow_guidance copy
// for mode="full" reviews, selecting the milestone closure reminder on
// review/* branches and the general full-audit reminder for all other phases.
func BuildFullReviewGuidance(phase BranchPhase) string {
	switch phase {
	case PhaseReview:
		return FullReviewGuidanceClosure
	default:
		return FullReviewGuidanceGeneral
	}
}

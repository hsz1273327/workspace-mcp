package workflow

import (
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"unicode"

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

// defaultBranchGuidance holds built-in, Owner-approved per-branch soft-guardrail
// copy. Each branch prefix is registered in its own dedicated issue after wording
// and length review so unapproved text never pollutes agent context.
//
// Why: Kept intentionally empty in the #243 foundation PR so operators can opt in
// to docs/design/*.md discovery while per-phase copy is reviewed and added per branch.
var defaultBranchGuidance = map[BranchPhase]string{}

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
	for _, r := range name {
		if unicode.IsControl(r) {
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

// DiscoverDesignDocs returns a bounded, lexicographically sorted list of regular
// non-hidden *.md filenames directly under <repoRoot>/docs/design (filenames
// only, never file contents), plus the total count of qualifying files found.
//
// Why: Reuses safefs.OpenPinnedRoot + safefs.OpenPinnedSubdirNoCreate so each
// path segment is inode-pinned (closing symlink-swap TOCTOU even within
// repoRoot), and silently returns empty when docs/design is absent or
// unreadable so branch transitions never fail.
func DiscoverDesignDocs(repoRoot string) ([]string, int) {
	rootDir := strings.TrimSpace(repoRoot)
	if rootDir == "" {
		return nil, 0
	}
	repoPinned, _, err := safefs.OpenPinnedRoot(rootDir)
	if err != nil {
		return nil, 0
	}
	defer func() { _ = repoPinned.Close() }()

	designRoot, err := safefs.OpenPinnedSubdirNoCreate(repoPinned, "docs/design")
	if err != nil {
		return nil, 0
	}
	defer func() { _ = designRoot.Close() }()

	dir, err := designRoot.Open(".")
	if err != nil {
		return nil, 0
	}
	defer func() { _ = dir.Close() }()

	//Why: Stream all directory entries in bounded chunks while keeping only the
	// lexicographically smallest MaxDesignDocs names in memory so large dirs
	// remain deterministic, report exact totals, and use O(MaxDesignDocs) RAM.
	const readChunkSize = 64
	top := make([]string, 0, MaxDesignDocs)
	total := 0
	for {
		entries, readErr := dir.ReadDir(readChunkSize)
		for _, entry := range entries {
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
		if readErr == io.EOF || len(entries) == 0 || readErr != nil {
			break
		}
	}
	return top, total
}

// BuildBranchGuidance renders built-in progressive-disclosure guidance for
// workflow branch transitions, enriched with discovered docs/design/*.md
// filenames on design/feature/fix/review branches when present.
func BuildBranchGuidance(branch, repoRoot string) string {
	return BuildBranchGuidanceWithTemplates(branch, repoRoot, defaultBranchGuidance)
}

// BuildBranchGuidanceWithTemplates renders branch guidance using the supplied
// per-phase template table plus bounded docs/design/*.md filename discovery.
func BuildBranchGuidanceWithTemplates(branch, repoRoot string, templates map[BranchPhase]string) string {
	phase := ClassifyBranch(branch)
	if phase == PhaseUnknown {
		return ""
	}
	var parts []string
	if base := strings.TrimSpace(templates[phase]); base != "" {
		parts = append(parts, base)
	}
	if phaseIncludesDesignDocs(phase) {
		docs, total := DiscoverDesignDocs(repoRoot)
		if len(docs) > 0 {
			if total > len(docs) {
				parts = append(parts, fmt.Sprintf("Design docs (%d/%d): %s.", len(docs), total, strings.Join(docs, ", ")))
			} else {
				parts = append(parts, fmt.Sprintf("Design docs: %s.", strings.Join(docs, ", ")))
			}
		}
	}
	return strings.Join(parts, " ")
}

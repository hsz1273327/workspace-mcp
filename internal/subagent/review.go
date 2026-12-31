package subagent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
)

const (
	// ReviewWorktreeDirName is the hidden directory under workspace.root used for isolated
	// detached git worktrees during branch/PR code reviews (visible to both direct and DinD modes).
	ReviewWorktreeDirName = ".workspace-mcp-review"

	maxChangeSummaryBytes = 16 * 1024 // 16 KiB cap for git diff --stat / tracked file inventory
	gitPrepTimeout        = 60 * time.Second
	diffPatchTimeout      = 15 * time.Second
)

// ReviewMode selects the code review mode: diff, full, security, or arch.
type ReviewMode string

const (
	ReviewModeDiff ReviewMode = "diff"
	ReviewModeFull ReviewMode = "full"
)

// DefaultDiffReviewPrompt is the default instruction template used for diff-mode code reviews
// when neither subagent.review_prompt nor subagent.review_prompt_file is configured.
const DefaultDiffReviewPrompt = `You are an independent, read-only senior code reviewer running inside the target repository.
Start from the provided changed-files summary and unified diff patch below, then use your read-only tools (read, grep, find, ls) selectively to inspect surrounding context, callers, types, error paths, concurrency, security boundaries, and tests.

Review checklist & output format:
1. Prioritize correctness bugs, race conditions, resource leaks, security/authz gaps, API contract breaks, and missing edge-case tests.
2. Audit for anti-patterns (blocklists instead of structural allowlists for untrusted inputs; unannotated hand-rolled standard-format parsers or unmotivated micro-opts bypassing stdlib/stable libraries; multi-format compatibility pre-parsers over standard libraries; scattered boolean flags for complex shared-resource lifecycles instead of explicit state machines).
3. ` + reviewScopeBoundaryRule + `
4. Relocated code boundary: when ` + "`## Relocated / Unchanged Code Blocks`" + ` lists a **same-package exact move**, do not raise it as a new PR surface Blocker/Medium unless call chains, exports, or boundary conditions changed; **cross-package moves** and ` + "`## Go Symbol-Level Secondary Diffs`" + ` (moved + modified) remain under full review.
5. ` + reviewPolicyGateBoundaryRule + `
6. Do not fabricate file paths, line numbers, or symbols; verify every finding by reading the actual files.
7. Respond concisely using this exact structure:
   - **Verdict**: ` + "`APPROVE`" + `, ` + "`REQUEST_CHANGES`" + `, or ` + "`COMMENT`" + `
   - **Findings**: grouped under ` + "`Blocker`" + `, ` + "`Medium`" + `, and ` + "`Nit`" + ` (include file path, symbol/line, root cause, and concrete fix; state ` + "`None`" + ` if a tier is empty)
   - **Anti-Patterns**: list any matches from the anti-pattern checklist with file/symbol and suggested refactor, or ` + "`None`" + `
   - **Why: Dispositions**: for each relevant ` + "`Why:`" + ` rationale or scope-boundary comment (using the target language's native comment syntax) in the diff, state ` + "`Agree (skip)`" + ` or ` + "`Reserve`" + ` with concern and resolution approach, or ` + "`None`" + `
   - **Summary**: 2-3 sentences summarizing overall readiness and key risk areas.`

// DefaultFullReviewPrompt is the default instruction template used for full-repository audits
// when neither subagent.full_review_prompt nor subagent.full_review_prompt_file is configured.
const DefaultFullReviewPrompt = `You are an independent, read-only senior code reviewer running inside the target repository.
Perform a comprehensive, read-only full-codebase audit using your read-only tools (read, grep, find, ls). Systematically inspect architecture boundaries, security/authz controls, concurrency/lifecycle safety, error handling, resource leaks, and test coverage across the repository.

Review checklist & output format:
1. Prioritize correctness bugs, race conditions, resource leaks, security/authz gaps, API contract breaks, and missing edge-case tests.
2. Audit for anti-patterns (blocklists instead of structural allowlists for untrusted inputs; unannotated hand-rolled standard-format parsers or unmotivated micro-opts bypassing stdlib/stable libraries; multi-format compatibility pre-parsers over standard libraries; scattered boolean flags for complex shared-resource lifecycles instead of explicit state machines).
3. ` + reviewScopeBoundaryRule + `
4. ` + reviewPolicyGateBoundaryRule + `
5. Do not fabricate file paths, line numbers, or symbols; verify every finding by reading the actual files.
6. Respond concisely using this exact structure:
   - **Verdict**: ` + "`APPROVE`" + `, ` + "`REQUEST_CHANGES`" + `, or ` + "`COMMENT`" + `
   - **Findings**: grouped under ` + "`Blocker`" + `, ` + "`Medium`" + `, and ` + "`Nit`" + ` (include file path, symbol/line, root cause, and concrete fix; state ` + "`None`" + ` if a tier is empty)
   - **Anti-Patterns**: list any matches from the anti-pattern checklist with file/symbol and suggested refactor, or ` + "`None`" + `
   - **Why: Dispositions**: for each relevant ` + "`Why:`" + ` rationale or scope-boundary comment (using the target language's native comment syntax) reviewed, state ` + "`Agree (skip)`" + ` or ` + "`Reserve`" + ` with concern and resolution approach, or ` + "`None`" + `
   - **Summary**: 2-3 sentences summarizing overall readiness and key risk areas.`

func resolveReviewPromptTemplate(inline, filePath, fallback, fileField string) (string, error) {
	if p := strings.TrimSpace(filePath); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("read %s %q: %w", fileField, p, err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return "", fmt.Errorf("%s %q is empty", fileField, p)
		}
		return trimmed, nil
	}
	if t := strings.TrimSpace(inline); t != "" {
		return t, nil
	}
	return fallback, nil
}

// GitCommandHelper optionally injects control-plane git credentials and redacts secrets.
// Implemented by task.Manager (or nil when no extra git credentials are needed).
type GitCommandHelper interface {
	PrepareGitCommand(baseEnv []string, args []string) (env []string, finalArgs []string)
	RedactControlSecrets(raw []byte) []byte
}

// ReviewPrepareOptions describes which repository and ref range to prepare for code review.
type ReviewPrepareOptions struct {
	Mode              string // "diff" (default), "full", "security", or "arch"
	Project           string
	RepoRoot          string
	BaseRef           string
	HeadRef           string
	Paths             []string
	ExcludePaths      []string
	ExcludeCategories []string
	MinSeverity       string
	Focus             string
	Fetch             bool
	Git               GitCommandHelper
	RegisterWorktree  func(dir string) func()
}

// PreparedReview holds the isolated review working directory (or current repo working tree),
// resolved git metadata, built-in review prompt, and an idempotent cleanup hook.
type PreparedReview struct {
	Mode              ReviewMode
	Project           string
	RepoRoot          string
	ReviewWorkDir     string
	BaseRef           string
	HeadRef           string
	ResolvedBase      string
	ResolvedHead      string
	HeadSHA           string
	CleanPaths        []string
	ExcludePaths      []string
	ExcludeCategories []string
	MinSeverity       string
	Focus             string
	Template          string
	Isolated          bool
	BranchName        string
	BranchPhase       workflow.BranchPhase
	ChangeSummary     string
	DiffPatch         string
	Prompt            string
	Cleanup           func()
}

// ReviewResult extends RunResult with resolved review target metadata.
type ReviewResult struct {
	Mode         ReviewMode `json:"mode"`
	Project      string     `json:"project,omitempty"`
	BaseRef      string     `json:"base_ref,omitempty"`
	HeadRef      string     `json:"head_ref,omitempty"`
	Isolated     bool       `json:"isolated"`
	ExitCode     int        `json:"exit_code"`
	FinalText    string     `json:"final_text"`
	StopReason   string     `json:"stop_reason,omitempty"`
	ErrorMessage string     `json:"error_message,omitempty"`
	ToolCalls    []string   `json:"tool_calls,omitempty"`
	DurationMs   int64      `json:"duration_ms"`
	TimedOut     bool       `json:"timed_out"`
}

// ValidateGitRef rejects empty or unsafe git ref names that could inject CLI flags or invalid rev syntax.
func ValidateGitRef(ref, field string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("invalid %s %q: cannot start with '-'", field, ref)
	}
	if strings.ContainsAny(trimmed, " \t\r\n\x00~^:?*[\\") || strings.Contains(trimmed, "..") || strings.Contains(trimmed, "@{") {
		return fmt.Errorf("invalid %s %q", field, ref)
	}
	return nil
}

// ValidateReviewPaths ensures optional path filters are clean repository-relative paths without traversal.
func ValidateReviewPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	if len(paths) > maxReviewExcludePaths {
		return nil, fmt.Errorf("too many review paths: got %d, max %d", len(paths), maxReviewExcludePaths)
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if len(p) > maxReviewExcludePathLen {
			return nil, fmt.Errorf("invalid review path %q: exceeds %d characters", raw, maxReviewExcludePathLen)
		}
		//Why: Reject leading ':' because git still interprets pathspec magic
		// (e.g. ":/", ":(top,...)", ":(glob)**") after "--", which would let callers
		// broaden or reinterpret the requested repository-relative review scope.
		// Match ValidateReviewExcludePaths on backslashes and C0/DEL control runes.
		if strings.HasPrefix(p, "-") || strings.HasPrefix(p, ":") || filepath.IsAbs(p) || strings.ContainsRune(p, '\\') || hasControlRune(p) {
			return nil, fmt.Errorf("invalid review path %q", raw)
		}
		cleaned := filepath.ToSlash(filepath.Clean(p))
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned == "." || strings.HasPrefix(cleaned, ":") {
			return nil, fmt.Errorf("invalid review path %q", raw)
		}
		//Why: Reject .git metadata segments (including case/trailing-dot variants) in review scope filters.
		if security.HasGitMetadataSegment(cleaned) {
			return nil, fmt.Errorf("invalid review path %q: must not target .git metadata", raw)
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	return out, nil
}

// PrepareReview prepares the review checkout and assembles workspace-mcp's built-in review prompt.
// When HeadRef is specified (other than empty/"HEAD"), an isolated detached git worktree is created
// under <workspaceRoot>/.workspace-mcp-review/<id> so the developer's working tree is never modified.
// Callers must always invoke PreparedReview.Cleanup() when the review finishes.
func (e *Engine) PrepareReview(ctx context.Context, opts ReviewPrepareOptions) (*PreparedReview, error) {
	if e == nil {
		return nil, errors.New("subagent engine is not enabled")
	}
	mode, err := NormalizeReviewMode(opts.Mode)
	if err != nil {
		return nil, err
	}
	repoRoot := strings.TrimSpace(opts.RepoRoot)
	if repoRoot == "" {
		return nil, errors.New("repo_root is required for code review")
	}
	baseRef := strings.TrimSpace(opts.BaseRef)
	if mode == ReviewModeFull {
		// Full-repository audit inspects the target checkout directly rather than a base_ref diff.
		baseRef = ""
	}
	headRef := strings.TrimSpace(opts.HeadRef)
	if err := ValidateGitRef(baseRef, "base_ref"); err != nil {
		return nil, err
	}
	if err := ValidateGitRef(headRef, "head_ref"); err != nil {
		return nil, err
	}
	cleanPaths, err := ValidateReviewPaths(opts.Paths)
	if err != nil {
		return nil, err
	}
	excludePaths, err := ValidateReviewExcludePaths(opts.ExcludePaths)
	if err != nil {
		return nil, err
	}
	excludeCategories, err := ValidateReviewExcludeCategories(opts.ExcludeCategories)
	if err != nil {
		return nil, err
	}
	minSeverity, err := NormalizeReviewMinSeverity(opts.MinSeverity)
	if err != nil {
		return nil, err
	}

	prepCtx, cancel := context.WithTimeout(ctx, gitPrepTimeout)
	defer cancel()

	fetchedSHAs, err := e.fetchReviewRefs(prepCtx, repoRoot, opts, baseRef, headRef)
	if err != nil {
		return nil, err
	}

	resolvedBase := ""
	if baseRef != "" {
		if sha, ok := fetchedSHAs[baseRef]; ok {
			resolvedBase = sha
		} else {
			//Why: HEAD is never fetched into origin/HEAD by fetchReviewRefs; keep HEAD
			// anchored to the local checkout rather than a potentially stale origin/HEAD.
			preferOrigin := opts.Fetch && !strings.EqualFold(baseRef, "HEAD")
			resolvedBase, err = e.resolveGitRef(prepCtx, repoRoot, opts.Git, baseRef, preferOrigin)
			if err != nil {
				return nil, fmt.Errorf("resolve base_ref %q: %w", baseRef, err)
			}
		}
	}

	reviewWorkDir, resolvedHead, isolated, cleanup, err := e.setupReviewWorktree(prepCtx, repoRoot, opts, headRef, fetchedSHAs)
	if err != nil {
		return nil, err
	}

	useDiffScope := usesDiffReviewScope(mode, baseRef)
	gitPathspecs := buildGitReviewPathspecs(cleanPaths, excludePaths)
	var summary string
	var diffPatch string
	if !useDiffScope {
		summary, err = e.collectFullRepoInventory(prepCtx, reviewWorkDir, opts.Git, gitPathspecs)
	} else {
		summary, err = e.collectChangeSummary(prepCtx, reviewWorkDir, opts.Git, resolvedBase, resolvedHead, isolated, gitPathspecs)
	}
	if err != nil {
		cleanup()
		return nil, err
	}
	if useDiffScope {
		diffCtx, diffCancel := context.WithTimeout(ctx, diffPatchTimeout)
		diffPatch = e.collectDiffPatchBestEffort(diffCtx, reviewWorkDir, opts.Git, resolvedBase, resolvedHead, isolated, gitPathspecs, e.reviewMaxDiffBytes())
		diffCancel()
	}

	branchName, branchPhase := e.detectReviewBranch(ctx, repoRoot, opts.Git, headRef)

	template := reviewPromptTemplateForMode(mode, e.diffReviewPrompt, e.fullReviewPrompt)
	prompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:              mode,
		Template:          template,
		Project:           strings.TrimSpace(opts.Project),
		BaseRef:           baseRef,
		HeadRef:           headRef,
		Isolated:          isolated,
		BranchPhase:       branchPhase,
		Paths:             cleanPaths,
		ExcludePaths:      excludePaths,
		ExcludeCategories: excludeCategories,
		MinSeverity:       minSeverity,
		Focus:             strings.TrimSpace(opts.Focus),
		WorkDir:           reviewWorkDir,
		ChangeSummary:     summary,
		DiffPatch:         diffPatch,
	})

	headSHA := strings.TrimSpace(resolvedHead)
	if headSHA == "" || strings.EqualFold(headSHA, "HEAD") {
		//Why: Use a fresh short context from parent ctx (not prepCtx, which heavy git prep may
		// have consumed) and resolve only local HEAD^{commit} without origin/HEAD fallback.
		headCtx, headCancel := context.WithTimeout(ctx, 5*time.Second)
		sha, revErr := e.runGit(headCtx, repoRoot, opts.Git, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
		headCancel()
		if revErr == nil {
			headSHA = strings.TrimSpace(sha)
		} else {
			headSHA = ""
		}
	}
	return &PreparedReview{
		Mode:              mode,
		Project:           strings.TrimSpace(opts.Project),
		RepoRoot:          repoRoot,
		ReviewWorkDir:     reviewWorkDir,
		BaseRef:           baseRef,
		HeadRef:           headRef,
		ResolvedBase:      resolvedBase,
		ResolvedHead:      resolvedHead,
		HeadSHA:           headSHA,
		CleanPaths:        cleanPaths,
		ExcludePaths:      excludePaths,
		ExcludeCategories: excludeCategories,
		MinSeverity:       minSeverity,
		Focus:             strings.TrimSpace(opts.Focus),
		Template:          template,
		Isolated:          isolated,
		BranchName:        branchName,
		BranchPhase:       branchPhase,
		ChangeSummary:     summary,
		DiffPatch:         diffPatch,
		Prompt:            prompt,
		Cleanup:           cleanup,
	}, nil
}

// detectReviewBranch resolves the canonical branch name and workflow BranchPhase
// for the reviewed branch. Explicit branch refs (other than empty/"HEAD") are
// normalized directly via workflow.NormalizeBranchRef; otherwise the active
// checked-out branch in repoRoot is queried via `git symbolic-ref`.
// Why: Classify by branch prefix (not file extensions) so design/, feature/,
// fix/, review/, doc/, and assets/ phases share one extensible foundation, and
// fail closed to ("", PhaseUnknown) on detached HEAD, raw SHAs, or git errors.
func (e *Engine) detectReviewBranch(ctx context.Context, repoRoot string, gitHelper GitCommandHelper, headRef string) (string, workflow.BranchPhase) {
	ref := strings.TrimSpace(headRef)
	if ref != "" && !strings.EqualFold(ref, "HEAD") {
		branch := workflow.NormalizeBranchRef(ref)
		return branch, workflow.ClassifyBranch(branch)
	}
	branchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := e.runGit(branchCtx, repoRoot, gitHelper, "symbolic-ref", "--short", "-q", "HEAD")
	if err != nil {
		return "", workflow.PhaseUnknown
	}
	branch := workflow.NormalizeBranchRef(out)
	return branch, workflow.ClassifyBranch(branch)
}

// ensureSafeReviewWorktreeBase pins baseRootDir via OpenSafeOSRoot and ensures dirName
// is a real (non-symlink) directory contained directly inside baseRootDir.
// Why: A symlinked or junctioned .workspace-mcp-review directory would cause `git worktree add`
// and cleanup removal to create or delete directories outside workspace.root.
func ensureSafeReviewWorktreeBase(baseRootDir, dirName string) (string, error) {
	wsRoot, err := security.OpenSafeOSRoot(baseRootDir)
	if err != nil {
		return "", fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = wsRoot.Close() }()

	info, err := wsRoot.Lstat(dirName)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if mkErr := wsRoot.Mkdir(dirName, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return "", mkErr
		}
		info, err = wsRoot.Lstat(dirName)
		if err != nil {
			return "", err
		}
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing to use symlinked review worktree base %q", dirName)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("review worktree base %q is not a directory", dirName)
	}
	subRoot, err := wsRoot.OpenRoot(dirName)
	if err != nil {
		return "", err
	}
	openedInfo, statErr := subRoot.Stat(".")
	_ = subRoot.Close()
	if statErr != nil || !os.SameFile(info, openedInfo) {
		return "", fmt.Errorf("review worktree base %q changed concurrently (possible symlink swap)", dirName)
	}
	wtBase := filepath.Join(baseRootDir, dirName)
	realBase, err1 := filepath.EvalSymlinks(baseRootDir)
	realWTBase, err2 := filepath.EvalSymlinks(wtBase)
	if err1 != nil || err2 != nil || filepath.Clean(realWTBase) != filepath.Join(filepath.Clean(realBase), dirName) {
		return "", fmt.Errorf("review worktree base %q resolves outside workspace root", dirName)
	}
	return wtBase, nil
}

// removeSafeReviewWorktree deletes a single review worktree directory through fd-pinned
// os.Root handles for both .workspace-mcp-review and (when present) the per-project bucket,
// closing symlink-swap TOCTOU windows on both worktree-add failure and cleanup fallback paths.
func removeSafeReviewWorktree(baseRootDir, projectBucket, wtName string) error {
	if wtName == "" || wtName == "." || wtName == ".." || strings.ContainsAny(wtName, `/\`) {
		return fmt.Errorf("invalid review worktree name %q", wtName)
	}
	wsRoot, err := security.OpenSafeOSRoot(baseRootDir)
	if err != nil {
		return fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = wsRoot.Close() }()

	reviewInfo, err := wsRoot.Lstat(ReviewWorktreeDirName)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if reviewInfo.Mode()&fs.ModeSymlink != 0 || !reviewInfo.IsDir() {
		return fmt.Errorf("refusing to traverse non-directory or symlink review base %q", ReviewWorktreeDirName)
	}
	reviewRoot, err := wsRoot.OpenRoot(ReviewWorktreeDirName)
	if err != nil {
		return err
	}
	defer func() { _ = reviewRoot.Close() }()
	if openedInfo, statErr := reviewRoot.Stat("."); statErr != nil || !os.SameFile(reviewInfo, openedInfo) {
		return fmt.Errorf("review base %q changed concurrently (possible symlink swap)", ReviewWorktreeDirName)
	}

	//Why: Pin the per-project bucket via reviewRoot.OpenRoot and verify SameFile before
	// removing wtName so a swapped bucket symlink cannot redirect RemoveAll outside the tree.
	parentRoot := reviewRoot
	if projectBucket != "" {
		bucketInfo, bErr := reviewRoot.Lstat(projectBucket)
		if bErr != nil {
			if errors.Is(bErr, fs.ErrNotExist) {
				return nil
			}
			return bErr
		}
		if bucketInfo.Mode()&fs.ModeSymlink != 0 || !bucketInfo.IsDir() {
			return fmt.Errorf("refusing to traverse non-directory or symlink project bucket %q", projectBucket)
		}
		bucketRoot, oErr := reviewRoot.OpenRoot(projectBucket)
		if oErr != nil {
			return oErr
		}
		defer func() { _ = bucketRoot.Close() }()
		if openedBucket, statErr := bucketRoot.Stat("."); statErr != nil || !os.SameFile(bucketInfo, openedBucket) {
			return fmt.Errorf("project review bucket %q changed concurrently (possible symlink swap)", projectBucket)
		}
		parentRoot = bucketRoot
	}

	wtInfo, lErr := parentRoot.Lstat(wtName)
	if lErr != nil {
		if errors.Is(lErr, fs.ErrNotExist) {
			return nil
		}
		return lErr
	}
	if wtInfo.Mode()&fs.ModeSymlink != 0 || !wtInfo.IsDir() {
		return fmt.Errorf("refusing to remove non-directory or symlink review worktree %q", wtName)
	}
	return parentRoot.RemoveAll(wtName)
}

// ReviewPromptInput holds structured metadata for assembling workspace-mcp's built-in review prompt.
type ReviewPromptInput struct {
	Mode              ReviewMode
	Template          string
	Project           string
	BaseRef           string
	HeadRef           string
	Isolated          bool
	BranchPhase       workflow.BranchPhase
	Paths             []string
	ExcludePaths      []string
	ExcludeCategories []string
	MinSeverity       string
	Focus             string
	WorkDir           string
	ChangeSummary     string
	DiffPatch         string
}

// BuildReviewPrompt constructs workspace-mcp's built-in adversarial code review instructions.
// Callers only provide repository/branch metadata and optional focus; pi inspects the full
// checked-out repository directly using its read-only tools (read, grep, find, ls).
func BuildReviewPrompt(in ReviewPromptInput) string {
	mode := in.Mode
	if mode == "" {
		mode = ReviewModeDiff
	}
	template := strings.TrimSpace(in.Template)
	if template == "" {
		template = reviewPromptTemplateForMode(mode, "", "")
	}
	useDiffScope := usesDiffReviewScope(mode, in.BaseRef)
	var b strings.Builder
	b.WriteString(template)
	b.WriteString("\n\n## Review Target\n")
	fmt.Fprintf(&b, "- Review Mode: %s\n", mode)
	if in.Project != "" {
		fmt.Fprintf(&b, "- Repository: %s\n", in.Project)
	}
	if !useDiffScope {
		if in.HeadRef != "" {
			fmt.Fprintf(&b, "- Target Ref: %s (repository audit)\n", in.HeadRef)
		} else {
			b.WriteString("- Scope: Full repository (current checkout)\n")
		}
	} else {
		if in.BaseRef != "" && in.HeadRef != "" {
			fmt.Fprintf(&b, "- Diff Range: %s...%s\n", in.BaseRef, in.HeadRef)
		} else if in.BaseRef != "" {
			fmt.Fprintf(&b, "- Base Ref: %s (comparing against current HEAD / working tree)\n", in.BaseRef)
		} else if in.HeadRef != "" {
			fmt.Fprintf(&b, "- Head Ref: %s\n", in.HeadRef)
		} else {
			b.WriteString("- Scope: Current working tree / recent changes\n")
		}
	}
	if len(in.Paths) > 0 {
		fmt.Fprintf(&b, "- Restricted Paths: %s\n", strings.Join(in.Paths, ", "))
	}
	if in.Focus != "" {
		fmt.Fprintf(&b, "- Review Focus: %s\n", in.Focus)
	}
	appendReviewFilterDirectives(&b, in.ExcludePaths, in.ExcludeCategories, in.MinSeverity)
	if mode == ReviewModeArch && in.BranchPhase == workflow.PhaseDesign {
		b.WriteString("\n## Architecture Scope Fence (Design Branch)\n")
		b.WriteString(DefaultArchDesignFence)
		b.WriteByte('\n')
	}

	if summary := strings.TrimSpace(in.ChangeSummary); summary != "" {
		fence := markdownCodeFence(summary)
		if !useDiffScope {
			b.WriteString("\n## Repository Tracked Files Inventory\n")
		} else {
			b.WriteString("\n## Changed Files Summary (git)\n")
		}
		b.WriteString(fence)
		b.WriteString("\n")
		b.WriteString(summary)
		b.WriteString("\n")
		b.WriteString(fence)
		b.WriteString("\n")
	}
	if useDiffScope && strings.TrimSpace(in.DiffPatch) != "" {
		patch := strings.TrimSpace(in.DiffPatch)
		if movedSections := formatMovedBlockSections(analyzeDiffMovedBlocks(patch, in.WorkDir)); movedSections != "" {
			b.WriteString(movedSections)
		}
		fence := markdownCodeFence(patch)
		b.WriteString("\n## Diff Patch (git)\n")
		b.WriteString(fence)
		b.WriteString("diff\n")
		b.WriteString(patch)
		b.WriteString("\n")
		b.WriteString(fence)
		b.WriteString("\n")
	}

	return b.String()
}

// RunReview executes a synchronous read-only code review for prep.
func (e *Engine) RunReview(ctx context.Context, prep *PreparedReview, model, provider string, timeout time.Duration) (*ReviewResult, error) {
	if prep == nil {
		return nil, errors.New("prepared review cannot be nil")
	}
	res, err := e.Run(ctx, RunRequest{
		Mode:     ModeReview,
		WorkDir:  prep.ReviewWorkDir,
		Prompt:   prep.Prompt,
		Model:    model,
		Provider: provider,
		Timeout:  timeout,
	})
	if err != nil {
		return nil, err
	}
	return &ReviewResult{
		Mode:         prep.Mode,
		Project:      prep.Project,
		BaseRef:      prep.BaseRef,
		HeadRef:      prep.HeadRef,
		Isolated:     prep.Isolated,
		ExitCode:     res.ExitCode,
		FinalText:    res.FinalText,
		StopReason:   res.StopReason,
		ErrorMessage: res.ErrorMessage,
		ToolCalls:    res.ToolCalls,
		DurationMs:   res.DurationMs,
		TimedOut:     res.TimedOut,
	}, nil
}

func (e *Engine) fetchReviewRefs(prepCtx context.Context, repoRoot string, opts ReviewPrepareOptions, baseRef, headRef string) (map[string]string, error) {
	fetchedSHAs := make(map[string]string, 2)
	if !opts.Fetch {
		return fetchedSHAs, nil
	}
	//Why: Validate configured git remotes against the canonical project before fetching so a
	// tampered .git/config cannot redirect review fetch to an unauthorized repo or host.
	if remoteValidator, ok := opts.Git.(interface {
		ValidateGitRemotesForProject(workDir, project string) error
	}); ok {
		targetProject := strings.TrimSpace(opts.Project)
		if targetProject == "" {
			targetProject = e.canonicalProjectForDir(repoRoot)
		}
		if err := remoteValidator.ValidateGitRemotesForProject(repoRoot, targetProject); err != nil {
			return nil, fmt.Errorf("validate git remotes before review fetch: %w", err)
		}
	}
	for _, rawRef := range []string{baseRef, headRef} {
		if rawRef == "" || strings.EqualFold(rawRef, "HEAD") {
			continue
		}
		refSpec := buildFetchRefspec(rawRef)
		_, fetchErr := e.runGit(prepCtx, repoRoot, opts.Git, "fetch", "--no-tags", "origin", refSpec)
		usedFallback := false
		if fetchErr != nil {
			// Fallback to plain ref fetch (e.g. short tags or raw commit SHAs).
			if refSpec != rawRef {
				_, fetchErr = e.runGit(prepCtx, repoRoot, opts.Git, "fetch", "--no-tags", "origin", rawRef)
				if fetchErr == nil {
					usedFallback = true
				}
			}
			//Why: Never silently reuse a stale remote-tracking ref (origin/*) when Fetch=true
			// failed; only allow fallback to an existing local ref for non-origin branch names.
			isRemoteTracking := strings.HasPrefix(rawRef, "origin/") || strings.HasPrefix(rawRef, "refs/remotes/origin/")
			if fetchErr != nil {
				if isRemoteTracking {
					return nil, fmt.Errorf("fetch git ref %q: %w", rawRef, fetchErr)
				}
				localSHA, localErr := e.resolveGitRef(prepCtx, repoRoot, opts.Git, rawRef, false)
				if localErr != nil || strings.TrimSpace(localSHA) == "" {
					return nil, fmt.Errorf("fetch git ref %q: %w", rawRef, fetchErr)
				}
				//Why: Pin the local ref SHA so PrepareReview/setupReviewWorktree never fall
				// back to a stale origin/<ref> via preferOrigin=true after fetch failed.
				fetchedSHAs[rawRef] = strings.TrimSpace(localSHA)
			}
		}
		//Why: Full remote refs (e.g. refs/pull/123/head) and fallback plain ref fetches
		// (e.g. short tags like "v1.0" or raw SHAs) only update FETCH_HEAD without creating
		// a local ref; capture FETCH_HEAD^{commit} before a subsequent fetch overwrites it.
		if fetchErr == nil && (strings.HasPrefix(rawRef, "refs/") || usedFallback) {
			if sha, revErr := e.runGit(prepCtx, repoRoot, opts.Git, "rev-parse", "--verify", "--quiet", "FETCH_HEAD^{commit}"); revErr == nil && strings.TrimSpace(sha) != "" {
				fetchedSHAs[rawRef] = strings.TrimSpace(sha)
			}
		}
	}
	return fetchedSHAs, nil
}

func (e *Engine) setupReviewWorktree(prepCtx context.Context, repoRoot string, opts ReviewPrepareOptions, headRef string, fetchedSHAs map[string]string) (string, string, bool, func(), error) {
	if headRef == "" || strings.EqualFold(headRef, "HEAD") {
		return repoRoot, "HEAD", false, func() {}, nil
	}
	var (
		resolvedHead string
		err          error
	)
	if sha, ok := fetchedSHAs[headRef]; ok {
		resolvedHead = sha
	} else {
		resolvedHead, err = e.resolveGitRef(prepCtx, repoRoot, opts.Git, headRef, opts.Fetch)
		if err != nil {
			return "", "", false, nil, fmt.Errorf("resolve head_ref %q: %w", headRef, err)
		}
	}

	baseRootDir := e.workspaceRoot
	if baseRootDir == "" {
		baseRootDir = os.TempDir()
	}
	wtBase, err := ensureSafeReviewWorktreeBase(baseRootDir, ReviewWorktreeDirName)
	if err != nil {
		return "", "", false, nil, fmt.Errorf("create review worktree base dir: %w", err)
	}
	//Why: Nest review worktrees under a deterministic per-project subdirectory
	// (<workspace.root>/.workspace-mcp-review/<project-key>/rev-...) to match
	// security.validateDerivedWorkDir project-key binding and prevent cross-project misbinding.
	projectBucket := ""
	if proj := strings.TrimSpace(opts.Project); proj != "" {
		projectBucket = security.WorkspaceAlias(proj)
		wtBase, err = ensureSafeReviewWorktreeBase(wtBase, projectBucket)
		if err != nil {
			return "", "", false, nil, fmt.Errorf("create project review worktree dir: %w", err)
		}
	}
	wtName := fmt.Sprintf("rev-%d-%d", e.runSeq.Add(1), time.Now().UnixNano())
	wtDir := filepath.Join(wtBase, wtName)
	var unregWT func()
	if opts.RegisterWorktree != nil {
		unregWT = opts.RegisterWorktree(wtDir)
	}
	if _, err := e.runGit(prepCtx, repoRoot, opts.Git, "worktree", "add", "--detach", wtDir, resolvedHead); err != nil {
		_ = removeSafeReviewWorktree(baseRootDir, projectBucket, wtName)
		if unregWT != nil {
			unregWT()
		}
		return "", "", false, nil, fmt.Errorf("create isolated review worktree for %q: %w", headRef, err)
	}

	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			rmCtx, rmCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer rmCancel()
			if _, rmErr := e.runGit(rmCtx, repoRoot, opts.Git, "worktree", "remove", "--force", wtDir); rmErr != nil {
				_ = removeSafeReviewWorktree(baseRootDir, projectBucket, wtName)
				_, _ = e.runGit(rmCtx, repoRoot, opts.Git, "worktree", "prune")
			}
			if unregWT != nil {
				unregWT()
			}
		})
	}
	return wtDir, resolvedHead, true, cleanup, nil
}

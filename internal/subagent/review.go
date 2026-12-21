package subagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// ReviewWorktreeDirName is the hidden directory under workspace.root used for isolated
	// detached git worktrees during branch/PR code reviews (visible to both direct and DinD modes).
	ReviewWorktreeDirName = ".workspace-mcp-review"

	maxChangeSummaryBytes = 16 * 1024 // 16 KiB cap for git diff --stat / tracked file inventory
	gitPrepTimeout        = 60 * time.Second
	diffPatchTimeout      = 15 * time.Second
)

// ReviewMode selects between change-focused diff review and whole-repository (or subtree) full audit.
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
2. Do not fabricate file paths, line numbers, or symbols; verify every finding by reading the actual files.
3. Respond concisely using this exact structure:
   - **Verdict**: ` + "`APPROVE`" + `, ` + "`REQUEST_CHANGES`" + `, or ` + "`COMMENT`" + `
   - **Findings**: grouped under ` + "`Blocker`" + `, ` + "`Medium`" + `, and ` + "`Nit`" + ` (include file path, symbol/line, root cause, and concrete fix; state ` + "`None`" + ` if a tier is empty)
   - **Summary**: 2-3 sentences summarizing overall readiness and key risk areas.`

// DefaultFullReviewPrompt is the default instruction template used for full-repository audits
// when neither subagent.full_review_prompt nor subagent.full_review_prompt_file is configured.
const DefaultFullReviewPrompt = `You are an independent, read-only senior code reviewer running inside the target repository.
Perform a comprehensive, read-only full-codebase audit using your read-only tools (read, grep, find, ls). Systematically inspect architecture boundaries, security/authz controls, concurrency/lifecycle safety, error handling, resource leaks, and test coverage across the repository.

Review checklist & output format:
1. Prioritize correctness bugs, race conditions, resource leaks, security/authz gaps, API contract breaks, and missing edge-case tests.
2. Do not fabricate file paths, line numbers, or symbols; verify every finding by reading the actual files.
3. Respond concisely using this exact structure:
   - **Verdict**: ` + "`APPROVE`" + `, ` + "`REQUEST_CHANGES`" + `, or ` + "`COMMENT`" + `
   - **Findings**: grouped under ` + "`Blocker`" + `, ` + "`Medium`" + `, and ` + "`Nit`" + ` (include file path, symbol/line, root cause, and concrete fix; state ` + "`None`" + ` if a tier is empty)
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

// NormalizeReviewMode validates and normalizes a review mode string (defaults to "diff").
func NormalizeReviewMode(raw string) (ReviewMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ReviewModeDiff):
		return ReviewModeDiff, nil
	case string(ReviewModeFull):
		return ReviewModeFull, nil
	default:
		return "", fmt.Errorf("invalid review mode %q (must be \"diff\" or \"full\")", raw)
	}
}

// GitCommandHelper optionally injects control-plane git credentials and redacts secrets.
// Implemented by task.Manager (or nil when no extra git credentials are needed).
type GitCommandHelper interface {
	PrepareGitCommand(baseEnv []string, args []string) (env []string, finalArgs []string)
	RedactControlSecrets(raw []byte) []byte
}

// ReviewPrepareOptions describes which repository and ref range to prepare for code review.
type ReviewPrepareOptions struct {
	Mode             string // "diff" (default) or "full"
	Project          string
	RepoRoot         string
	BaseRef          string
	HeadRef          string
	Paths            []string
	Focus            string
	Fetch            bool
	Git              GitCommandHelper
	RegisterWorktree func(dir string) func()
}

// PreparedReview holds the isolated review working directory (or current repo working tree),
// resolved git metadata, built-in review prompt, and an idempotent cleanup hook.
type PreparedReview struct {
	Mode          ReviewMode
	Project       string
	RepoRoot      string
	ReviewWorkDir string
	BaseRef       string
	HeadRef       string
	Isolated      bool
	ChangeSummary string
	DiffPatch     string
	Prompt        string
	Cleanup       func()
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
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		//Why: Reject leading ':' because git still interprets pathspec magic
		// (e.g. ":/", ":(top,...)", ":(glob)**") after "--", which would let callers
		// broaden or reinterpret the requested repository-relative review scope.
		if strings.HasPrefix(p, "-") || strings.HasPrefix(p, ":") || filepath.IsAbs(p) || strings.ContainsAny(p, "\r\n\x00") {
			return nil, fmt.Errorf("invalid review path %q", raw)
		}
		cleaned := filepath.ToSlash(filepath.Clean(p))
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned == "." || strings.HasPrefix(cleaned, ":") {
			return nil, fmt.Errorf("invalid review path %q", raw)
		}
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

	prepCtx, cancel := context.WithTimeout(ctx, gitPrepTimeout)
	defer cancel()

	fetchedSHAs := make(map[string]string, 2)
	// Optionally fetch requested refs from origin so CI/PR reviews see the latest remote commits.
	if opts.Fetch {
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
			if fetchErr != nil {
				// Fallback to plain ref fetch (e.g. tags or raw commit SHAs).
				if refSpec != rawRef {
					_, fetchErr = e.runGit(prepCtx, repoRoot, opts.Git, "fetch", "--no-tags", "origin", rawRef)
				}
				if fetchErr != nil && !e.gitRefExists(prepCtx, repoRoot, opts.Git, rawRef, true) {
					return nil, fmt.Errorf("fetch git ref %q: %w", rawRef, fetchErr)
				}
			}
			// Full remote refs (e.g. refs/pull/123/head or non-local refs/heads/feature) fetched
			// without a destination refspec only update FETCH_HEAD; capture the commit SHA before
			// a subsequent fetch overwrites FETCH_HEAD.
			if fetchErr == nil && strings.HasPrefix(rawRef, "refs/") {
				if sha, revErr := e.runGit(prepCtx, repoRoot, opts.Git, "rev-parse", "--verify", "--quiet", "FETCH_HEAD^{commit}"); revErr == nil && strings.TrimSpace(sha) != "" {
					fetchedSHAs[rawRef] = strings.TrimSpace(sha)
				}
			}
		}
	}

	resolvedBase := ""
	if baseRef != "" {
		if sha, ok := fetchedSHAs[baseRef]; ok {
			resolvedBase = sha
		} else {
			resolvedBase, err = e.resolveGitRef(prepCtx, repoRoot, opts.Git, baseRef, opts.Fetch)
			if err != nil {
				return nil, fmt.Errorf("resolve base_ref %q: %w", baseRef, err)
			}
		}
	}

	reviewWorkDir := repoRoot
	resolvedHead := "HEAD"
	isolated := false
	cleanup := func() {}

	if headRef != "" && !strings.EqualFold(headRef, "HEAD") {
		if sha, ok := fetchedSHAs[headRef]; ok {
			resolvedHead = sha
		} else {
			resolvedHead, err = e.resolveGitRef(prepCtx, repoRoot, opts.Git, headRef, opts.Fetch)
			if err != nil {
				return nil, fmt.Errorf("resolve head_ref %q: %w", headRef, err)
			}
		}

		baseRootDir := e.workspaceRoot
		if baseRootDir == "" {
			baseRootDir = os.TempDir()
		}
		wtBase, err := ensureSafeReviewWorktreeBase(baseRootDir, ReviewWorktreeDirName)
		if err != nil {
			return nil, fmt.Errorf("create review worktree base dir: %w", err)
		}
		wtDir := filepath.Join(wtBase, fmt.Sprintf("rev-%d-%d", e.runSeq.Add(1), time.Now().UnixNano()))
		var unregWT func()
		if opts.RegisterWorktree != nil {
			unregWT = opts.RegisterWorktree(wtDir)
		}
		if _, err := e.runGit(prepCtx, repoRoot, opts.Git, "worktree", "add", "--detach", wtDir, resolvedHead); err != nil {
			_ = os.RemoveAll(wtDir)
			if unregWT != nil {
				unregWT()
			}
			return nil, fmt.Errorf("create isolated review worktree for %q: %w", headRef, err)
		}
		reviewWorkDir = wtDir
		isolated = true

		var cleanupOnce sync.Once
		cleanup = func() {
			cleanupOnce.Do(func() {
				rmCtx, rmCancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer rmCancel()
				if _, rmErr := e.runGit(rmCtx, repoRoot, opts.Git, "worktree", "remove", "--force", wtDir); rmErr != nil {
					if _, verifyErr := ensureSafeReviewWorktreeBase(baseRootDir, ReviewWorktreeDirName); verifyErr == nil {
						_ = os.RemoveAll(wtDir)
					}
					_, _ = e.runGit(rmCtx, repoRoot, opts.Git, "worktree", "prune")
				}
				if unregWT != nil {
					unregWT()
				}
			})
		}
	}

	var summary string
	var diffPatch string
	if mode == ReviewModeFull {
		summary, err = e.collectFullRepoInventory(prepCtx, reviewWorkDir, opts.Git, cleanPaths)
	} else {
		summary, err = e.collectChangeSummary(prepCtx, reviewWorkDir, opts.Git, resolvedBase, resolvedHead, isolated, cleanPaths)
	}
	if err != nil {
		cleanup()
		return nil, err
	}
	if mode != ReviewModeFull {
		diffCtx, diffCancel := context.WithTimeout(ctx, diffPatchTimeout)
		diffPatch = e.collectDiffPatchBestEffort(diffCtx, reviewWorkDir, opts.Git, resolvedBase, resolvedHead, isolated, cleanPaths, e.reviewMaxDiffBytes())
		diffCancel()
	}

	template := e.diffReviewPrompt
	if mode == ReviewModeFull {
		template = e.fullReviewPrompt
	}
	prompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:          mode,
		Template:      template,
		Project:       strings.TrimSpace(opts.Project),
		BaseRef:       baseRef,
		HeadRef:       headRef,
		Isolated:      isolated,
		Paths:         cleanPaths,
		Focus:         strings.TrimSpace(opts.Focus),
		ChangeSummary: summary,
		DiffPatch:     diffPatch,
	})

	return &PreparedReview{
		Mode:          mode,
		Project:       strings.TrimSpace(opts.Project),
		RepoRoot:      repoRoot,
		ReviewWorkDir: reviewWorkDir,
		BaseRef:       baseRef,
		HeadRef:       headRef,
		Isolated:      isolated,
		ChangeSummary: summary,
		DiffPatch:     diffPatch,
		Prompt:        prompt,
		Cleanup:       cleanup,
	}, nil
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

// ReviewPromptInput holds structured metadata for assembling workspace-mcp's built-in review prompt.
type ReviewPromptInput struct {
	Mode          ReviewMode
	Template      string
	Project       string
	BaseRef       string
	HeadRef       string
	Isolated      bool
	Paths         []string
	Focus         string
	ChangeSummary string
	DiffPatch     string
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
		if mode == ReviewModeFull {
			template = DefaultFullReviewPrompt
		} else {
			template = DefaultDiffReviewPrompt
		}
	}
	var b strings.Builder
	b.WriteString(template)
	b.WriteString("\n\n## Review Target\n")
	fmt.Fprintf(&b, "- Review Mode: %s\n", mode)
	if in.Project != "" {
		fmt.Fprintf(&b, "- Repository: %s\n", in.Project)
	}
	if mode == ReviewModeFull {
		if in.HeadRef != "" {
			fmt.Fprintf(&b, "- Target Ref: %s (full repository audit)\n", in.HeadRef)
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

	if summary := strings.TrimSpace(in.ChangeSummary); summary != "" {
		fence := markdownCodeFence(summary)
		if mode == ReviewModeFull {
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
	if mode != ReviewModeFull && strings.TrimSpace(in.DiffPatch) != "" {
		patch := strings.TrimSpace(in.DiffPatch)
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

func (e *Engine) reviewMaxDiffBytes() int {
	if e == nil || e.cfg.ReviewMaxDiffBytes <= 0 {
		return config.DefaultReviewMaxDiffBytes
	}
	if e.cfg.ReviewMaxDiffBytes > config.MaxReviewMaxDiffBytes {
		return config.MaxReviewMaxDiffBytes
	}
	return e.cfg.ReviewMaxDiffBytes
}

func (e *Engine) runGitDiffRange(ctx context.Context, workDir string, gitHelper GitCommandHelper, rangeSpec string, extraFlags, paths []string) (string, error) {
	buildArgs := func(r string) []string {
		args := make([]string, 0, len(extraFlags)+len(paths)+3)
		args = append(args, "diff")
		args = append(args, extraFlags...)
		args = append(args, r)
		if len(paths) > 0 {
			args = append(args, "--")
			args = append(args, paths...)
		}
		return args
	}
	out, err := e.runGit(ctx, workDir, gitHelper, buildArgs(rangeSpec)...)
	if err != nil {
		// Fallback to two-dot diff when there is no common merge-base (e.g. shallow clone).
		out, err = e.runGit(ctx, workDir, gitHelper, buildArgs(strings.Replace(rangeSpec, "...", "..", 1))...)
	}
	return out, err
}

func (e *Engine) collectChangeSummary(ctx context.Context, workDir string, gitHelper GitCommandHelper, resolvedBase, resolvedHead string, isolated bool, paths []string) (string, error) {
	var sections []string

	if resolvedBase != "" {
		rangeSpec := resolvedBase + "..." + resolvedHead
		if !isolated {
			rangeSpec = resolvedBase + "...HEAD"
		}
		nameStatusOut, err := e.runGitDiffRange(ctx, workDir, gitHelper, rangeSpec, []string{"--name-status"}, paths)
		if err != nil {
			return "", fmt.Errorf("compute git diff summary: %w", err)
		}
		if s := strings.TrimSpace(nameStatusOut); s != "" {
			sections = append(sections, s)
		}
		if statOut, statErr := e.runGitDiffRange(ctx, workDir, gitHelper, rangeSpec, []string{"--stat"}, paths); statErr == nil && strings.TrimSpace(statOut) != "" {
			sections = append(sections, "Diff stat:\n"+strings.TrimSpace(statOut))
		}
	}

	if !isolated {
		statusArgs := []string{"status", "--short"}
		if len(paths) > 0 {
			statusArgs = append(statusArgs, "--")
			statusArgs = append(statusArgs, paths...)
		}
		if stOut, err := e.runGit(ctx, workDir, gitHelper, statusArgs...); err == nil && strings.TrimSpace(stOut) != "" {
			sections = append(sections, "Working tree status:\n"+strings.TrimSpace(stOut))
		}
		if resolvedBase == "" {
			diffArgs := []string{"diff", "--stat", "HEAD"}
			if len(paths) > 0 {
				diffArgs = append(diffArgs, "--")
				diffArgs = append(diffArgs, paths...)
			}
			if dOut, err := e.runGit(ctx, workDir, gitHelper, diffArgs...); err == nil && strings.TrimSpace(dOut) != "" {
				sections = append(sections, "Uncommitted diff stat:\n"+strings.TrimSpace(dOut))
			}
		}
	}

	if len(sections) == 0 && resolvedBase == "" {
		// Fallback to latest commit summary when reviewing a clean branch with no base_ref.
		if showOut, err := e.runGit(ctx, workDir, gitHelper, "show", "--stat", "--oneline", "-n", "1", "HEAD"); err == nil && strings.TrimSpace(showOut) != "" {
			sections = append(sections, "Latest commit:\n"+strings.TrimSpace(showOut))
		}
	}

	combined := strings.ToValidUTF8(strings.Join(sections, "\n\n"), "\uFFFD")
	if len(combined) > maxChangeSummaryBytes {
		marker := "\n... [summary truncated]"
		if budget := maxChangeSummaryBytes - len(marker); budget > 0 {
			combined = truncateUTF8Bytes(combined, budget) + marker
		} else {
			combined = truncateUTF8Bytes(combined, maxChangeSummaryBytes)
		}
	}
	return combined, nil
}

func (e *Engine) collectDiffPatchBestEffort(ctx context.Context, workDir string, gitHelper GitCommandHelper, resolvedBase, resolvedHead string, isolated bool, paths []string, maxBytes int) string {
	diffPatch, err := e.collectDiffPatch(ctx, workDir, gitHelper, resolvedBase, resolvedHead, isolated, paths, maxBytes)
	if err != nil {
		return fmt.Sprintf("(diff patch unavailable: %v; inspect changed files with read/grep)", err)
	}
	return diffPatch
}

func (e *Engine) collectDiffPatch(ctx context.Context, workDir string, gitHelper GitCommandHelper, resolvedBase, resolvedHead string, isolated bool, paths []string, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		return "", nil
	}
	var sections []string

	if resolvedBase != "" {
		rangeSpec := resolvedBase + "..." + resolvedHead
		if !isolated {
			rangeSpec = resolvedBase + "...HEAD"
		}
		out, err := e.runGitDiffRange(ctx, workDir, gitHelper, rangeSpec, []string{"--no-color", "--unified=3"}, paths)
		if err != nil {
			return "", fmt.Errorf("compute git diff patch: %w", err)
		}
		if s := strings.TrimSpace(out); s != "" {
			sections = append(sections, s)
		}
	}

	if !isolated {
		diffArgs := []string{"diff", "--no-color", "--unified=3", "HEAD"}
		if len(paths) > 0 {
			diffArgs = append(diffArgs, "--")
			diffArgs = append(diffArgs, paths...)
		}
		if dOut, err := e.runGit(ctx, workDir, gitHelper, diffArgs...); err == nil && strings.TrimSpace(dOut) != "" {
			if resolvedBase == "" {
				sections = append(sections, strings.TrimSpace(dOut))
			} else {
				sections = append(sections, "# Uncommitted working-tree diff\n"+strings.TrimSpace(dOut))
			}
		}
	}

	if len(sections) == 0 && resolvedBase == "" {
		showArgs := []string{"show", "--no-color", "--format=", "--unified=3", "-n", "1", "HEAD"}
		if len(paths) > 0 {
			showArgs = append(showArgs, "--")
			showArgs = append(showArgs, paths...)
		}
		if showOut, err := e.runGit(ctx, workDir, gitHelper, showArgs...); err == nil && strings.TrimSpace(showOut) != "" {
			sections = append(sections, strings.TrimSpace(showOut))
		}
	}

	combined := strings.ToValidUTF8(strings.Join(sections, "\n\n"), "\uFFFD")
	if len(combined) > maxBytes {
		marker := "\n... [diff truncated at " + strconv.Itoa(maxBytes) + " bytes; inspect remaining changed files with read/grep]"
		if budget := maxBytes - len(marker); budget > 0 {
			combined = truncateUTF8Bytes(combined, budget) + marker
		} else {
			combined = truncateUTF8Bytes(combined, maxBytes)
		}
	}
	return combined, nil
}

func markdownCodeFence(content string) string {
	maxRun := 0
	cur := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	n := 3
	if maxRun >= n {
		n = maxRun + 1
	}
	return strings.Repeat("`", n)
}

func buildFetchRefspec(ref string) string {
	if strings.HasPrefix(ref, "refs/") || strings.HasPrefix(ref, "origin/") || isHexSHA(ref) {
		return ref
	}
	return "+refs/heads/" + ref + ":refs/remotes/origin/" + ref
}

func isHexSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func (e *Engine) resolveGitRef(ctx context.Context, repoRoot string, gitHelper GitCommandHelper, ref string, preferOrigin bool) (string, error) {
	var candidates []string
	if !strings.HasPrefix(ref, "refs/") && !strings.HasPrefix(ref, "origin/") && !isHexSHA(ref) {
		if preferOrigin {
			candidates = []string{"origin/" + ref, ref}
		} else {
			candidates = []string{ref, "origin/" + ref}
		}
	} else {
		candidates = []string{ref}
	}
	var lastErr error
	for _, cand := range candidates {
		out, err := e.runGit(ctx, repoRoot, gitHelper, "rev-parse", "--verify", "--quiet", cand+"^{commit}")
		if err == nil && strings.TrimSpace(out) != "" {
			return strings.TrimSpace(out), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("ref not found")
	}
	return "", lastErr
}

func (e *Engine) gitRefExists(ctx context.Context, repoRoot string, gitHelper GitCommandHelper, ref string, preferOrigin bool) bool {
	if strings.TrimSpace(ref) == "" {
		return false
	}
	_, err := e.resolveGitRef(ctx, repoRoot, gitHelper, ref, preferOrigin)
	return err == nil
}

func (e *Engine) canonicalProjectForDir(dir string) string {
	if e == nil || e.workspaceRoot == "" || dir == "" {
		return ""
	}
	baseDir := dir
	if parentRepo := linkedWorktreeMainRepo(dir); parentRepo != "" {
		baseDir = parentRepo
	}
	rel, err := filepath.Rel(filepath.Clean(e.workspaceRoot), filepath.Clean(baseDir))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) < 3 {
		return ""
	}
	return parts[0] + "/" + parts[1] + "/" + parts[2]
}

func isRemoteGitSubcommand(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if a == "--" {
			return false
		}
		if strings.HasPrefix(a, "-") {
			if a == "-c" || a == "-C" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" {
				i++
			}
			continue
		}
		switch strings.ToLower(a) {
		case "fetch", "ls-remote", "pull", "push", "clone":
			return true
		default:
			return false
		}
	}
	return false
}

func (e *Engine) runGit(ctx context.Context, dir string, gitHelper GitCommandHelper, args ...string) (string, error) {
	if err := security.ValidateRepoGitConfig(dir); err != nil {
		return "", err
	}
	if gitHelper != nil && isRemoteGitSubcommand(args) {
		if remoteValidator, ok := gitHelper.(interface {
			ValidateGitRemotesForProject(workDir, project string) error
		}); ok {
			baseDir := dir
			if parentRepo := linkedWorktreeMainRepo(dir); parentRepo != "" {
				baseDir = parentRepo
			}
			if project := e.canonicalProjectForDir(baseDir); project != "" {
				if err := remoteValidator.ValidateGitRemotesForProject(baseDir, project); err != nil {
					return "", err
				}
			}
		}
	}
	baseEnv := e.output.FilterEnv(os.Environ())
	safeSubArgs := security.InjectNoExtDiff(args)
	finalArgs := safeSubArgs
	cmdEnv := baseEnv
	if gitHelper != nil {
		if hostHelper, ok := gitHelper.(interface {
			PrepareGitCommandForHost(host string, baseEnv []string, args []string) ([]string, []string)
		}); ok {
			host := ""
			baseDir := dir
			if parentRepo := linkedWorktreeMainRepo(dir); parentRepo != "" {
				baseDir = parentRepo
			}
			if e.workspaceRoot != "" && baseDir != "" {
				if rel, err := filepath.Rel(filepath.Clean(e.workspaceRoot), filepath.Clean(baseDir)); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					parts := strings.Split(filepath.ToSlash(rel), "/")
					if len(parts) >= 3 {
						host = parts[0]
					}
				}
			}
			cmdEnv, finalArgs = hostHelper.PrepareGitCommandForHost(host, baseEnv, safeSubArgs)
		} else {
			cmdEnv, finalArgs = gitHelper.PrepareGitCommand(baseEnv, safeSubArgs)
		}
	}
	// Prepend hardened control-plane git flags and scope safe.directory to dir (plus parent repo if linked worktree).
	withSafe := make([]string, 0, len(finalArgs)+20)
	withSafe = append(withSafe, security.SafeGitArgs(security.IsReadOnlyGitSubcommand(args))...)
	if dir != "" {
		withSafe = append(withSafe, "-c", "safe.directory="+dir)
		if parentRepo := linkedWorktreeMainRepo(dir); parentRepo != "" && parentRepo != dir {
			withSafe = append(withSafe, "-c", "safe.directory="+parentRepo)
		}
	}
	withSafe = append(withSafe, finalArgs...)

	cmd := exec.CommandContext(ctx, "git", withSafe...)
	cmd.Dir = dir
	//Why: Prevent interactive credential prompts and isolate git + remote-helper children
	// in their own process group with bounded WaitDelay so timeouts never hang on open pipes.
	cmd.Env = security.MergeEnvPairs(cmdEnv, []string{"GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat"})

	const maxReviewGitOutputBytes = 4 * 1024 * 1024
	outBuf := &reviewBoundedBuffer{limit: maxReviewGitOutputBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	err := procutil.RunWithContext(ctx, cmd)

	clean := outBuf.buf.Bytes()
	if gitHelper != nil {
		clean = gitHelper.RedactControlSecrets(clean)
	}
	clean = e.RedactSecrets(clean)
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(clean)))
	}
	return string(clean), nil
}

func (e *Engine) collectFullRepoInventory(ctx context.Context, workDir string, gitHelper GitCommandHelper, paths []string) (string, error) {
	args := []string{"ls-files"}
	if len(paths) > 0 {
		args = append(args, "--")
		args = append(args, paths...)
	}
	out, err := e.runGit(ctx, workDir, gitHelper, args...)
	if err != nil {
		return "", fmt.Errorf("list repository files for full review: %w", err)
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return "(no tracked files matched)", nil
	}
	lines := strings.Split(trimmed, "\n")
	header := fmt.Sprintf("Total tracked files: %d\n", len(lines))
	combined := header + trimmed
	if len(combined) > maxChangeSummaryBytes {
		combined = truncateUTF8Bytes(combined, maxChangeSummaryBytes) + "\n... [inventory truncated; use find/ls/grep to explore remaining files]"
	}
	return combined, nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func linkedWorktreeMainRepo(dir string) string {
	raw, err := security.ReadRegularFileBounded(filepath.Join(dir, ".git"), 64*1024)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(raw))
	gitDir, ok := strings.CutPrefix(line, "gitdir:")
	if !ok {
		return ""
	}
	gitDir = strings.TrimSpace(gitDir)
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(dir, gitDir)
	}
	// Typical linked worktree path: <repo>/.git/worktrees/<name>
	clean := filepath.Clean(gitDir)
	parent := filepath.Dir(filepath.Dir(clean))
	if filepath.Base(parent) == ".git" {
		return filepath.Dir(parent)
	}
	return ""
}

type reviewBoundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *reviewBoundedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

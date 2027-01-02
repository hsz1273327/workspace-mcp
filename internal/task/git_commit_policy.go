package task

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	defaultDocsReviewedTrailer = "Docs-Reviewed: no-change"
	defaultDesignDocMaxBytes   = 25 * 1024
	maxCommitMsgFileBytes      = 256 * 1024
	bilingualLinkScanLines     = 15
)

var defaultCommitDocGlobs = []string{
	"README.md",
	"README.*.md",
	"docs/**",
	"config.example.*",
	"docker-compose.example.*",
	".env.example",
}

// GitCommitPolicy configures control-plane pre-commit static checks for run_control_cli(git commit).
type GitCommitPolicy struct {
	Enabled                    bool
	RequireBilingualParity     *bool
	CheckBilingualLinks        *bool
	EnforceDocBranchOnly       *bool
	EnforceDesignBranchOnly    *bool
	BlockReleaseWithDesignDocs *bool
	DesignDocMaxBytes          *int64
	AllowedBranchPrefixes      []string
	PublicSurfaceGlobs         []string
	DocGlobs                   []string
	DocsReviewedTrailer        string
	Projects                   map[string]GitCommitProjectPolicy
}

// GitCommitProjectPolicy overrides GitCommitPolicy for a specific repository or prefix.
type GitCommitProjectPolicy struct {
	Enabled                    *bool
	RequireBilingualParity     *bool
	CheckBilingualLinks        *bool
	EnforceDocBranchOnly       *bool
	EnforceDesignBranchOnly    *bool
	BlockReleaseWithDesignDocs *bool
	DesignDocMaxBytes          *int64
	AllowedBranchPrefixes      []string
	PublicSurfaceGlobs         []string
	DocGlobs                   []string
	DocsReviewedTrailer        string
}

type effectiveGitCommitPolicy struct {
	enabled                    bool
	requireBilingualParity     bool
	checkBilingualLinks        bool
	enforceDocBranchOnly       bool
	enforceDesignBranchOnly    bool
	blockReleaseWithDesignDocs bool
	designDocMaxBytes          int64
	allowedBranchPrefixes      []string
	publicSurfaceGlobs         []string
	docGlobs                   []string
	docsReviewedTrailer        string
}

func resolveEffectiveGitCommitPolicy(policy GitCommitPolicy, project string) effectiveGitCommitPolicy {
	boolOrDefault := func(p *bool, def bool) bool {
		if p == nil {
			return def
		}
		return *p
	}
	int64OrDefault := func(p *int64, def int64) int64 {
		if p == nil {
			return def
		}
		return *p
	}

	eff := effectiveGitCommitPolicy{
		enabled:                    policy.Enabled,
		requireBilingualParity:     boolOrDefault(policy.RequireBilingualParity, true),
		checkBilingualLinks:        boolOrDefault(policy.CheckBilingualLinks, true),
		enforceDocBranchOnly:       boolOrDefault(policy.EnforceDocBranchOnly, true),
		enforceDesignBranchOnly:    boolOrDefault(policy.EnforceDesignBranchOnly, true),
		blockReleaseWithDesignDocs: boolOrDefault(policy.BlockReleaseWithDesignDocs, true),
		designDocMaxBytes:          int64OrDefault(policy.DesignDocMaxBytes, defaultDesignDocMaxBytes),
		allowedBranchPrefixes:      append([]string(nil), policy.AllowedBranchPrefixes...),
		publicSurfaceGlobs:         append([]string(nil), policy.PublicSurfaceGlobs...),
		docGlobs:                   append([]string(nil), policy.DocGlobs...),
		docsReviewedTrailer:        strings.TrimSpace(policy.DocsReviewedTrailer),
	}

	// Longest-prefix match in policy.Projects.
	normProj := strings.Trim(filepath.ToSlash(strings.TrimSpace(project)), "/")
	bestLen := -1
	var bestOverride *GitCommitProjectPolicy
	for rawKey, ov := range policy.Projects {
		key := strings.Trim(filepath.ToSlash(strings.TrimSpace(rawKey)), "/")
		if key == "" {
			continue
		}
		if normProj == key || strings.HasPrefix(normProj, key+"/") {
			if len(key) > bestLen {
				bestLen = len(key)
				ovCopy := ov
				bestOverride = &ovCopy
			}
		}
	}
	if bestOverride != nil {
		if bestOverride.Enabled != nil {
			eff.enabled = *bestOverride.Enabled
		}
		if bestOverride.RequireBilingualParity != nil {
			eff.requireBilingualParity = *bestOverride.RequireBilingualParity
		}
		if bestOverride.CheckBilingualLinks != nil {
			eff.checkBilingualLinks = *bestOverride.CheckBilingualLinks
		}
		if bestOverride.EnforceDocBranchOnly != nil {
			eff.enforceDocBranchOnly = *bestOverride.EnforceDocBranchOnly
		}
		if bestOverride.EnforceDesignBranchOnly != nil {
			eff.enforceDesignBranchOnly = *bestOverride.EnforceDesignBranchOnly
		}
		if bestOverride.BlockReleaseWithDesignDocs != nil {
			eff.blockReleaseWithDesignDocs = *bestOverride.BlockReleaseWithDesignDocs
		}
		if bestOverride.DesignDocMaxBytes != nil {
			eff.designDocMaxBytes = *bestOverride.DesignDocMaxBytes
		}
		if len(bestOverride.AllowedBranchPrefixes) > 0 {
			eff.allowedBranchPrefixes = append([]string(nil), bestOverride.AllowedBranchPrefixes...)
		}
		if len(bestOverride.PublicSurfaceGlobs) > 0 {
			eff.publicSurfaceGlobs = append([]string(nil), bestOverride.PublicSurfaceGlobs...)
		}
		if len(bestOverride.DocGlobs) > 0 {
			eff.docGlobs = append([]string(nil), bestOverride.DocGlobs...)
		}
		if strings.TrimSpace(bestOverride.DocsReviewedTrailer) != "" {
			eff.docsReviewedTrailer = strings.TrimSpace(bestOverride.DocsReviewedTrailer)
		}
	}

	if len(eff.docGlobs) == 0 {
		eff.docGlobs = append([]string(nil), defaultCommitDocGlobs...)
	}
	if eff.docsReviewedTrailer == "" {
		eff.docsReviewedTrailer = defaultDocsReviewedTrailer
	}
	return eff
}

func gitGlobalOptionConsumesNextArg(flag string) bool {
	switch flag {
	case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source":
		return true
	default:
		return false
	}
}

// findGitSubcommand locates the git subcommand and its index in args, skipping
// leading global git flags and any separate values they consume.
// Why: Skipping global option values (e.g. `git -c key=val commit` or
// `git -C dir push`) prevents option values from being mistaken for the
// subcommand or bypassing commit-policy / credential-scoping checks.
func findGitSubcommand(args []string) (string, int) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return "", -1
		}
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") && gitGlobalOptionConsumesNextArg(arg) {
				i++
			}
			continue
		}
		return strings.ToLower(strings.TrimSpace(arg)), i
	}
	return "", -1
}

// isGitCommitCommand reports whether args invokes `git commit` (excluding --help/-h/--dry-run).
func isGitCommitCommand(args []string) (bool, []string) {
	subcmd, idx := findGitSubcommand(args)
	if subcmd != "commit" || idx < 0 {
		return false, nil
	}
	subArgs := args[idx+1:]
	for j := 0; j < len(subArgs); j++ {
		sa := subArgs[j]
		if sa == "--" {
			break
		}
		canon := canonicalizeCommitLongOption(sa)
		if canon == "--help" || sa == "-h" || canon == "--dry-run" {
			return false, nil
		}
		if strings.HasPrefix(sa, "-") && !strings.Contains(sa, "=") && commitOptionConsumesNextArg(sa) {
			j++ // skip the option value so `-m --help` / `--mess --dry-run` cannot bypass commit policy
		}
	}
	return true, subArgs
}

func (m *Manager) evaluateGitCommitPolicy(ctx context.Context, repoRoot, resolvedDir, project string, args []string, cmdEnv []string) ([]string, error) {
	return evaluateGitCommitPolicyWithWarnings(ctx, repoRoot, resolvedDir, project, args, cmdEnv, m.controlPolicy.gitCommitPolicy)
}

func evaluateGitCommitPolicyStatic(ctx context.Context, repoRoot, resolvedDir, project string, args []string, cmdEnv []string, policy GitCommitPolicy) error {
	_, err := evaluateGitCommitPolicyWithWarnings(ctx, repoRoot, resolvedDir, project, args, cmdEnv, policy)
	return err
}

func evaluateGitCommitPolicyWithWarnings(ctx context.Context, repoRoot, resolvedDir, project string, args []string, cmdEnv []string, policy GitCommitPolicy) ([]string, error) {
	isCommit, commitArgs := isGitCommitCommand(args)
	if !isCommit {
		return nil, nil
	}
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	if !eff.enabled {
		return nil, nil
	}
	//Why: Fail closed on malformed globs even when GitCommitPolicy is constructed
	// programmatically without config.Load so broken patterns never silently disable gates.
	for _, g := range eff.publicSurfaceGlobs {
		if err := security.ValidateRelativeGlob(g); err != nil {
			return nil, fmt.Errorf("git commit policy gate: invalid public_surface_globs entry %q: %w", g, err)
		}
	}
	for _, g := range eff.docGlobs {
		if err := security.ValidateRelativeGlob(g); err != nil {
			return nil, fmt.Errorf("git commit policy gate: invalid doc_globs entry %q: %w", g, err)
		}
	}

	if commitHasPathspecFromFileFlag(commitArgs) {
		return nil, errcode.New(errcode.PolicyBlocked, "git commit policy gate blocked commit: --pathspec-from-file and --pathspec-file-nul are not allowed when commit policy is enforced")
	}

	// 0. Ensure resolvedDir belongs to the canonical repository root (not a nested git repo).
	// Why: RunControlCLI executes `git commit` in resolvedDir while policy commands inspect
	// canonical repoRoot; rejecting nested repositories prevents committing in an inner repo
	// while the outer repo's empty index bypasses branch/doc/public-surface gates.
	if resolvedDir != "" && resolvedDir != repoRoot {
		if err := ensureSameGitTopLevel(ctx, repoRoot, resolvedDir, cmdEnv); err != nil {
			return nil, err
		}
	}

	// 1. Collect staged files (and tracked modified files when -a/--all is passed).
	stagedFiles, err := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--cached", "--name-only", "-z"})
	if err != nil {
		return nil, fmt.Errorf("git commit policy gate: list staged files: %w", err)
	}
	worktreeOverrides := make(map[string]struct{})
	if commitHasAllFlag(commitArgs) {
		modified, modErr := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--name-only", "-z"})
		if modErr != nil {
			return nil, fmt.Errorf("git commit policy gate: list modified tracked files for -a/--all: %w", modErr)
		}
		stagedFiles = mergeUniqueSorted(stagedFiles, modified)
		for _, f := range modified {
			worktreeOverrides[f] = struct{}{}
		}
	}
	if pathspecs := extractCommitPathspecs(commitArgs); len(pathspecs) > 0 {
		diffArgs := append([]string{"diff", "--name-only", "-z", "HEAD", "--"}, pathspecs...)
		psFiles, psErr := gitNameOnlyListInDir(ctx, repoRoot, resolvedDir, resolvedDir, cmdEnv, diffArgs)
		if psErr != nil {
			//Why: Never synthesize file paths from raw pathspecs (a directory pathspec like "docs"
			// matches docs/** via zero-segment ** and would bypass Docs-Reviewed under --include).
			// Only fall back to tracked index expansion when HEAD is unborn; fail closed on real errors.
			hasHead, headErr := gitHasHeadStrict(ctx, repoRoot, resolvedDir, cmdEnv)
			if headErr != nil {
				return nil, fmt.Errorf("git commit policy gate: probe HEAD for commit pathspecs: %w", headErr)
			}
			if hasHead {
				return nil, fmt.Errorf("git commit policy gate: resolve commit pathspecs: %w", psErr)
			}
			lsArgs := append([]string{"ls-files", "--full-name", "-z", "--"}, pathspecs...)
			lsFiles, lsErr := gitNameOnlyListInDir(ctx, repoRoot, resolvedDir, resolvedDir, cmdEnv, lsArgs)
			if lsErr != nil {
				return nil, fmt.Errorf("git commit policy gate: resolve commit pathspecs on unborn HEAD: %w", lsErr)
			}
			psFiles = lsFiles
		}
		if len(psFiles) > 0 {
			stagedFiles = mergeUniqueSorted(stagedFiles, psFiles)
			for _, f := range psFiles {
				worktreeOverrides[f] = struct{}{}
			}
		}
	}

	// 2. Determine current branch name.
	branch, err := gitCurrentBranch(ctx, repoRoot, resolvedDir, cmdEnv)
	if err != nil {
		return nil, fmt.Errorf("git commit policy gate: resolve current branch: %w", err)
	}

	// 3. Optional branch prefix whitelist.
	if len(eff.allowedBranchPrefixes) > 0 {
		matched := false
		for _, prefix := range eff.allowedBranchPrefixes {
			if strings.HasPrefix(branch, prefix) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, errcode.Newf(errcode.PolicyBlocked, "git commit policy gate blocked commit on branch %q: branch name must start with one of %v", branch, eff.allowedBranchPrefixes)
		}
	}

	if len(stagedFiles) == 0 {
		return nil, nil
	}

	// 4. doc/* branch isolation: reject non-doc files on doc/* or docs/* branches.
	if eff.enforceDocBranchOnly && (strings.HasPrefix(branch, "doc/") || strings.HasPrefix(branch, "docs/")) {
		var nonDoc []string
		for _, f := range stagedFiles {
			if !security.MatchAnyGlob(eff.docGlobs, f) && !strings.HasSuffix(strings.ToLower(f), ".md") {
				nonDoc = append(nonDoc, f)
			}
		}
		if len(nonDoc) > 0 {
			return nil, errcode.Newf(errcode.PolicyBlocked, "git commit policy gate blocked commit on documentation branch %q: non-documentation files staged: %s", branch, strings.Join(nonDoc, ", "))
		}
	}

	// 4b. design/* branch isolation: reject non-doc files on design/* branches.
	if err := checkDesignBranchIsolation(branch, stagedFiles, eff); err != nil {
		return nil, err
	}

	root, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("git commit policy gate: open repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	stagedSet := make(map[string]struct{}, len(stagedFiles))
	for _, f := range stagedFiles {
		stagedSet[f] = struct{}{}
	}

	// 5 & 6. Bilingual document parity and top-of-file language switch relative link checks
	// against the actual Git index blobs (with working-tree overrides only for -a/pathspec commits).
	docSrc := &gitIndexDocSource{
		ctx:               ctx,
		repoRoot:          repoRoot,
		resolvedDir:       resolvedDir,
		cmdEnv:            cmdEnv,
		root:              root,
		worktreeOverrides: worktreeOverrides,
	}
	if err := checkBilingualDocsWithSource(docSrc, stagedFiles, stagedSet, eff); err != nil {
		return nil, err
	}

	// 6b. Non-blocking bloat warning for oversized docs/design/*.md files.
	warnings, err := checkDesignDocSizeWarnings(docSrc, stagedFiles, eff.designDocMaxBytes)
	if err != nil {
		return nil, err
	}

	// 7. Public-surface code-to-doc alignment gate.
	if err := checkPublicSurfaceDocAlignment(stagedFiles, eff, func() (string, error) {
		return extractCommitMessage(ctx, root, repoRoot, resolvedDir, cmdEnv, commitArgs)
	}); err != nil {
		return nil, err
	}

	return warnings, nil
}

// checkPublicSurfaceDocAlignment enforces that public-surface code changes include aligned
// documentation/example-config changes or an explicit Docs-Reviewed trailer.
func checkPublicSurfaceDocAlignment(files []string, eff effectiveGitCommitPolicy, loadCommitMsg func() (string, error)) error {
	if len(eff.publicSurfaceGlobs) == 0 || len(files) == 0 {
		return nil
	}
	var publicTouched []string
	hasDocChange := false
	for _, f := range files {
		if security.MatchAnyGlob(eff.docGlobs, f) {
			hasDocChange = true
		}
		if isTestFilePath(f) {
			continue
		}
		if security.MatchAnyGlob(eff.publicSurfaceGlobs, f) {
			publicTouched = append(publicTouched, f)
		}
	}
	if len(publicTouched) == 0 || hasDocChange {
		return nil
	}
	commitMsg := ""
	if loadCommitMsg != nil {
		var msgErr error
		commitMsg, msgErr = loadCommitMsg()
		if msgErr != nil {
			return msgErr
		}
	}
	if !hasTrailerLine(commitMsg, eff.docsReviewedTrailer) {
		return errcode.Newf(
			errcode.PolicyBlocked,
			"git commit policy gate blocked commit: public-surface files (%s) have no matching documentation/example-config changes; either include aligned docs or add trailer %q in the commit message",
			strings.Join(publicTouched, ", "),
			eff.docsReviewedTrailer,
		)
	}
	return nil
}

func ensureSameGitTopLevel(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) error {
	args := make([]string, 0, 16)
	args = append(args, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot, "-c", "safe.directory="+resolvedDir)
	args = append(args, "rev-parse", "--show-toplevel")
	//Why: Construct with exec.Command so os/exec watchCtx does not bypass ReapGuard; OutputWithContext handles ctx cancellation.
	cmd := exec.Command("git", args...)
	cmd.Dir = resolvedDir
	cmd.Env = cmdEnv
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		return fmt.Errorf("git commit policy gate: resolve git toplevel for work_dir: %w", err)
	}
	top := filepath.Clean(strings.TrimSpace(string(out)))
	canonRoot := filepath.Clean(repoRoot)
	if evalTop, err := filepath.EvalSymlinks(top); err == nil {
		top = evalTop
	}
	if evalRoot, err := filepath.EvalSymlinks(canonRoot); err == nil {
		canonRoot = evalRoot
	}
	if top != canonRoot {
		return errcode.Newf(
			errcode.PolicyBlocked,
			"git commit policy gate blocked commit: work_dir belongs to a nested git repository (%s) outside canonical repository root; commit policy only permits commits against the canonical workspace repository",
			top,
		)
	}
	return nil
}

func gitNameOnlyList(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, subArgs []string) ([]string, error) {
	return gitNameOnlyListInDir(ctx, repoRoot, resolvedDir, repoRoot, cmdEnv, subArgs)
}

func gitNameOnlyListInDir(ctx context.Context, repoRoot, resolvedDir, cmdDir string, cmdEnv []string, subArgs []string) ([]string, error) {
	args := make([]string, 0, len(subArgs)+16)
	args = append(args, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot)
	if resolvedDir != repoRoot {
		args = append(args, "-c", "safe.directory="+resolvedDir)
	}
	args = append(args, subArgs...)
	//Why: Construct with exec.Command so os/exec watchCtx does not bypass ReapGuard; OutputWithContext handles ctx cancellation.
	cmd := exec.Command("git", args...)
	cmd.Dir = cmdDir
	cmd.Env = cmdEnv
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		s := string(raw)
		if s != "" {
			files = append(files, filepath.ToSlash(s))
		}
	}
	sort.Strings(files)
	return files, nil
}

func gitCurrentBranch(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) (string, error) {
	args := append([]string{}, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot)
	if resolvedDir != repoRoot {
		args = append(args, "-c", "safe.directory="+resolvedDir)
	}
	args = append(args, "symbolic-ref", "--short", "HEAD")
	cmd := exec.Command("git", args...)
	cmd.Dir = repoRoot
	cmd.Env = cmdEnv
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	// Fallback for detached HEAD.
	revArgs := append([]string{}, security.SafeGitArgs(true)...)
	revArgs = append(revArgs, "-c", "safe.directory="+repoRoot)
	revArgs = append(revArgs, "rev-parse", "--abbrev-ref", "HEAD")
	revCmd := exec.Command("git", revArgs...)
	revCmd.Dir = repoRoot
	revCmd.Env = cmdEnv
	revOut, revErr := procutil.OutputWithContext(ctx, revCmd)
	if revErr != nil {
		return "", revErr
	}
	return strings.TrimSpace(string(revOut)), nil
}

func mergeUniqueSorted(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		set[s] = struct{}{}
	}
	for _, s := range b {
		set[s] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func isTestFilePath(relPath string) bool {
	slashed := strings.ToLower(filepath.ToSlash(relPath))
	base := path.Base(slashed)
	return strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.")
}

// checkDesignBranchIsolation blocks non-documentation staged files on design/* branches.
// Why: Milestone kickoff design/* branches exist solely for frozen architecture contracts
// and docs; enforcing this in the control plane protects every managed repository uniformly.
func checkDesignBranchIsolation(branch string, stagedFiles []string, eff effectiveGitCommitPolicy) error {
	if !eff.enforceDesignBranchOnly || !strings.HasPrefix(branch, "design/") {
		return nil
	}
	var nonDoc []string
	for _, f := range stagedFiles {
		if !security.MatchAnyGlob(eff.docGlobs, f) && !strings.HasSuffix(strings.ToLower(f), ".md") {
			nonDoc = append(nonDoc, f)
		}
	}
	if len(nonDoc) > 0 {
		return errcode.Newf(errcode.PolicyBlocked, "git commit policy gate blocked commit on design branch %q: non-documentation files staged: %s", branch, strings.Join(nonDoc, ", "))
	}
	return nil
}

func checkDesignDocSizeWarnings(docSrc *gitIndexDocSource, stagedFiles []string, maxBytes int64) ([]string, error) {
	//Why: Fail closed on negative limits even when GitCommitPolicy is constructed
	// programmatically without config.Load; only 0 explicitly disables the bloat warning.
	if maxBytes < 0 {
		return nil, fmt.Errorf("git commit policy gate: invalid design_doc_max_bytes %d (must be >= 0)", maxBytes)
	}
	if maxBytes == 0 {
		return nil, nil
	}
	var warnings []string
	for _, f := range stagedFiles {
		if !isDesignDocPath(f) {
			continue
		}
		size, exists, err := docSrc.Size(f)
		if err != nil {
			return nil, fmt.Errorf("git commit policy gate: inspect size of design doc %q: %w", f, err)
		}
		if !exists || size <= maxBytes {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"design doc bloat warning: %s is %d bytes (limit %d bytes); keep docs/design/*.md focused on contracts rather than implementation code",
			f, size, maxBytes,
		))
	}
	return warnings, nil
}

package task

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	defaultDocsReviewedTrailer = "Docs-Reviewed: no-change"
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
	Enabled                bool
	RequireBilingualParity *bool
	CheckBilingualLinks    *bool
	EnforceDocBranchOnly   *bool
	AllowedBranchPrefixes  []string
	PublicSurfaceGlobs     []string
	DocGlobs               []string
	DocsReviewedTrailer    string
	Projects               map[string]GitCommitProjectPolicy
}

// GitCommitProjectPolicy overrides GitCommitPolicy for a specific repository or prefix.
type GitCommitProjectPolicy struct {
	Enabled                *bool
	RequireBilingualParity *bool
	CheckBilingualLinks    *bool
	EnforceDocBranchOnly   *bool
	AllowedBranchPrefixes  []string
	PublicSurfaceGlobs     []string
	DocGlobs               []string
	DocsReviewedTrailer    string
}

type effectiveGitCommitPolicy struct {
	enabled                bool
	requireBilingualParity bool
	checkBilingualLinks    bool
	enforceDocBranchOnly   bool
	allowedBranchPrefixes  []string
	publicSurfaceGlobs     []string
	docGlobs               []string
	docsReviewedTrailer    string
}

func resolveEffectiveGitCommitPolicy(policy GitCommitPolicy, project string) effectiveGitCommitPolicy {
	boolOrDefault := func(p *bool, def bool) bool {
		if p == nil {
			return def
		}
		return *p
	}

	eff := effectiveGitCommitPolicy{
		enabled:                policy.Enabled,
		requireBilingualParity: boolOrDefault(policy.RequireBilingualParity, true),
		checkBilingualLinks:    boolOrDefault(policy.CheckBilingualLinks, true),
		enforceDocBranchOnly:   boolOrDefault(policy.EnforceDocBranchOnly, true),
		allowedBranchPrefixes:  append([]string(nil), policy.AllowedBranchPrefixes...),
		publicSurfaceGlobs:     append([]string(nil), policy.PublicSurfaceGlobs...),
		docGlobs:               append([]string(nil), policy.DocGlobs...),
		docsReviewedTrailer:    strings.TrimSpace(policy.DocsReviewedTrailer),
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

func (m *Manager) evaluateGitCommitPolicy(ctx context.Context, repoRoot, resolvedDir, project string, args []string, cmdEnv []string) error {
	return evaluateGitCommitPolicyStatic(ctx, repoRoot, resolvedDir, project, args, cmdEnv, m.controlPolicy.gitCommitPolicy)
}

func evaluateGitCommitPolicyStatic(ctx context.Context, repoRoot, resolvedDir, project string, args []string, cmdEnv []string, policy GitCommitPolicy) error {
	isCommit, commitArgs := isGitCommitCommand(args)
	if !isCommit {
		return nil
	}
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	if !eff.enabled {
		return nil
	}
	//Why: Fail closed on malformed globs even when GitCommitPolicy is constructed
	// programmatically without config.Load so broken patterns never silently disable gates.
	for _, g := range eff.publicSurfaceGlobs {
		if err := security.ValidateRelativeGlob(g); err != nil {
			return fmt.Errorf("git commit policy gate: invalid public_surface_globs entry %q: %w", g, err)
		}
	}
	for _, g := range eff.docGlobs {
		if err := security.ValidateRelativeGlob(g); err != nil {
			return fmt.Errorf("git commit policy gate: invalid doc_globs entry %q: %w", g, err)
		}
	}

	if commitHasPathspecFromFileFlag(commitArgs) {
		return fmt.Errorf("git commit policy gate blocked commit: --pathspec-from-file and --pathspec-file-nul are not allowed when commit policy is enforced")
	}

	// 0. Ensure resolvedDir belongs to the canonical repository root (not a nested git repo).
	// Why: RunControlCLI executes `git commit` in resolvedDir while policy commands inspect
	// canonical repoRoot; rejecting nested repositories prevents committing in an inner repo
	// while the outer repo's empty index bypasses branch/doc/public-surface gates.
	if resolvedDir != "" && resolvedDir != repoRoot {
		if err := ensureSameGitTopLevel(ctx, repoRoot, resolvedDir, cmdEnv); err != nil {
			return err
		}
	}

	// 1. Collect staged files (and tracked modified files when -a/--all is passed).
	stagedFiles, err := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--cached", "--name-only", "-z"})
	if err != nil {
		return fmt.Errorf("git commit policy gate: list staged files: %w", err)
	}
	worktreeOverrides := make(map[string]struct{})
	if commitHasAllFlag(commitArgs) {
		modified, modErr := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--name-only", "-z"})
		if modErr != nil {
			return fmt.Errorf("git commit policy gate: list modified tracked files for -a/--all: %w", modErr)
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
			if gitHasHead(ctx, repoRoot, resolvedDir, cmdEnv) {
				return fmt.Errorf("git commit policy gate: resolve commit pathspecs: %w", psErr)
			}
			lsArgs := append([]string{"ls-files", "--full-name", "-z", "--"}, pathspecs...)
			lsFiles, lsErr := gitNameOnlyListInDir(ctx, repoRoot, resolvedDir, resolvedDir, cmdEnv, lsArgs)
			if lsErr != nil {
				return fmt.Errorf("git commit policy gate: resolve commit pathspecs on unborn HEAD: %w", lsErr)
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
		return fmt.Errorf("git commit policy gate: resolve current branch: %w", err)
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
			return fmt.Errorf("git commit policy gate blocked commit on branch %q: branch name must start with one of %v", branch, eff.allowedBranchPrefixes)
		}
	}

	if len(stagedFiles) == 0 {
		return nil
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
			return fmt.Errorf("git commit policy gate blocked commit on documentation branch %q: non-documentation files staged: %s", branch, strings.Join(nonDoc, ", "))
		}
	}

	root, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return fmt.Errorf("git commit policy gate: open repo root: %w", err)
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
		return err
	}

	// 7. Public-surface code-to-doc alignment gate.
	if len(eff.publicSurfaceGlobs) > 0 {
		var publicTouched []string
		hasDocChange := false
		for _, f := range stagedFiles {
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
		if len(publicTouched) > 0 && !hasDocChange {
			commitMsg, msgErr := extractCommitMessage(ctx, root, repoRoot, resolvedDir, cmdEnv, commitArgs)
			if msgErr != nil {
				return msgErr
			}
			if !hasTrailerLine(commitMsg, eff.docsReviewedTrailer) {
				return fmt.Errorf(
					"git commit policy gate blocked commit: staged public-surface files (%s) have no matching documentation/example-config changes; either stage aligned docs or include trailer %q in the commit message",
					strings.Join(publicTouched, ", "),
					eff.docsReviewedTrailer,
				)
			}
		}
	}

	return nil
}

func ensureSameGitTopLevel(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) error {
	args := make([]string, 0, 16)
	args = append(args, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot, "-c", "safe.directory="+resolvedDir)
	args = append(args, "rev-parse", "--show-toplevel")
	cmd := exec.CommandContext(ctx, "git", args...)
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
		return fmt.Errorf(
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
	cmd := exec.CommandContext(ctx, "git", args...)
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

func gitHasHead(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) bool {
	args := make([]string, 0, 20)
	args = append(args, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot)
	if resolvedDir != "" && resolvedDir != repoRoot {
		args = append(args, "-c", "safe.directory="+resolvedDir)
	}
	args = append(args, "rev-parse", "--verify", "-q", "HEAD")
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoRoot
	cmd.Env = cmdEnv
	_, err := procutil.OutputWithContext(ctx, cmd)
	return err == nil
}

func gitCurrentBranch(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) (string, error) {
	args := append([]string{}, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot)
	if resolvedDir != repoRoot {
		args = append(args, "-c", "safe.directory="+resolvedDir)
	}
	args = append(args, "symbolic-ref", "--short", "HEAD")
	cmd := exec.CommandContext(ctx, "git", args...)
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
	revCmd := exec.CommandContext(ctx, "git", revArgs...)
	revCmd.Dir = repoRoot
	revCmd.Env = cmdEnv
	revOut, revErr := procutil.OutputWithContext(ctx, revCmd)
	if revErr != nil {
		return "", revErr
	}
	return strings.TrimSpace(string(revOut)), nil
}

// gitCommitLongOptions is the canonical list of `git commit` long options used to
// expand unambiguous Git parse-options abbreviations (e.g. `--mess` -> `--message`,
// `--cle` -> `--cleanup`, `--dry` -> `--dry-run`) so abbreviations cannot bypass policy.
var gitCommitLongOptions = []string{
	"--ahead-behind", "--all", "--allow-empty", "--allow-empty-message", "--amend",
	"--author", "--branch", "--cleanup", "--date", "--dry-run", "--edit", "--file",
	"--fixup", "--gpg-sign", "--help", "--include", "--interactive", "--long",
	"--message", "--no-ahead-behind", "--no-edit", "--no-gpg-sign", "--no-post-rewrite",
	"--no-signoff", "--no-status", "--no-verify", "--null", "--only", "--patch",
	"--pathspec-file-nul", "--pathspec-from-file", "--porcelain", "--quiet",
	"--reedit-message", "--reset-author", "--reuse-message", "--short", "--signoff",
	"--squash", "--status", "--template", "--trailer", "--untracked-files",
	"--verbose", "--verify",
}

func canonicalizeCommitLongOption(flagName string) string {
	if !strings.HasPrefix(flagName, "--") || len(flagName) <= 2 || strings.Contains(flagName, "=") {
		return flagName
	}
	match := ""
	for _, opt := range gitCommitLongOptions {
		if opt == flagName {
			return opt
		}
		if strings.HasPrefix(opt, flagName) {
			if match != "" {
				return flagName // ambiguous abbreviation
			}
			match = opt
		}
	}
	if match != "" {
		return match
	}
	return flagName
}

func commitOptionConsumesNextArg(arg string) bool {
	canon := canonicalizeCommitLongOption(arg)
	switch canon {
	case "-m", "--message",
		"-F", "--file",
		"-t", "--template",
		"-C", "--reuse-message",
		"-c", "--reedit-message",
		"--fixup", "--squash",
		"--author", "--date",
		"--cleanup", "--trailer",
		"--pathspec-from-file":
		return true
	}
	// Parse bundled short options (e.g. -am, -aF, -sC): if a required-value short
	// option appears at the end of the cluster with no attached value, it consumes
	// the next argument; if characters follow it in the same token, they are its
	// attached argument.
	if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 2 {
		shorts := arg[1:]
		for j := 0; j < len(shorts); j++ {
			switch shorts[j] {
			case 'S', 'u':
				//Why: -S (<keyid>) and -u (<mode>) take optional attached values;
				// any trailing characters in the same token are their value, never
				// another short flag, and they never consume the next argv token.
				return false
			case 'm', 'F', 't', 'C', 'c':
				return j == len(shorts)-1
			}
		}
	}
	return false
}

func commitHasAllFlag(commitArgs []string) bool {
	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if arg == "--" {
			break
		}
		if canonicalizeCommitLongOption(arg) == "--all" {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				switch arg[j] {
				case 'a':
					return true
				case 'S', 'u', 'm', 'F', 't', 'C', 'c':
					// Remainder of token (or next arg for required-value flags) is the option value, not flags.
					j = len(arg)
				}
			}
		}
		if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") && commitOptionConsumesNextArg(arg) {
			i++
		}
	}
	return false
}

func commitHasPathspecFromFileFlag(commitArgs []string) bool {
	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if arg == "--" {
			break
		}
		flagName, _, _ := strings.Cut(arg, "=")
		if len(flagName) >= len("--path") && (strings.HasPrefix("--pathspec-from-file", flagName) || strings.HasPrefix("--pathspec-file-nul", flagName)) {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") && commitOptionConsumesNextArg(arg) {
			i++
		}
	}
	return false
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

// bilingualSiblingCandidates returns expected paired language sibling paths for
// README.md <-> README.zh-CN.md, docs/<x>.md <-> docs/<x>.zh-CN.md / docs/<x>.en.md.
func bilingualSiblingCandidates(relPath string) []string {
	slashed := filepath.ToSlash(relPath)
	switch slashed {
	case "README.md":
		return []string{"README.zh-CN.md"}
	case "README.zh-CN.md":
		return []string{"README.md"}
	}
	if !strings.HasPrefix(slashed, "docs/") || !strings.HasSuffix(slashed, ".md") {
		return nil
	}
	switch {
	case strings.HasSuffix(slashed, ".zh-CN.md"):
		return []string{strings.TrimSuffix(slashed, ".zh-CN.md") + ".md"}
	case strings.HasSuffix(slashed, ".en.md"):
		return []string{strings.TrimSuffix(slashed, ".en.md") + ".md"}
	default:
		base := strings.TrimSuffix(slashed, ".md")
		return []string{base + ".zh-CN.md", base + ".en.md"}
	}
}

func isBilingualMarkdownPath(relPath string) bool {
	slashed := filepath.ToSlash(relPath)
	if slashed == "README.md" || slashed == "README.zh-CN.md" {
		return true
	}
	return strings.HasPrefix(slashed, "docs/") && strings.HasSuffix(slashed, ".md")
}

var mdLinkPattern = regexp.MustCompile(`\[[^\]]+\]\(([^)\s]+)\)`)

type commitDocSource interface {
	Exists(relPath string) (bool, error)
	ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error)
}

type rootDocSource struct {
	root *security.SafeRoot
}

func (s *rootDocSource) Exists(relPath string) (bool, error) {
	f, err := security.OpenReadOnlyInRoot(s.root, relPath, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	_ = f.Close()
	return true, nil
}

func (s *rootDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	f, err := security.OpenReadOnlyInRoot(s.root, relPath, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

type gitIndexDocSource struct {
	ctx               context.Context
	repoRoot          string
	resolvedDir       string
	cmdEnv            []string
	root              *security.SafeRoot
	worktreeOverrides map[string]struct{}
}

func (s *gitIndexDocSource) gitBaseArgs(subArgs ...string) []string {
	args := make([]string, 0, len(subArgs)+16)
	args = append(args, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+s.repoRoot)
	if s.resolvedDir != "" && s.resolvedDir != s.repoRoot {
		args = append(args, "-c", "safe.directory="+s.resolvedDir)
	}
	args = append(args, subArgs...)
	return args
}

func (s *gitIndexDocSource) Exists(relPath string) (bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Exists(relPath)
	}
	cmd := exec.CommandContext(s.ctx, "git", s.gitBaseArgs("cat-file", "-e", ":"+relPath)...)
	cmd.Dir = s.repoRoot
	cmd.Env = s.cmdEnv
	_, err := procutil.OutputWithContext(s.ctx, cmd)
	if err == nil {
		return true, nil
	}
	if s.ctx != nil && s.ctx.Err() != nil {
		return false, s.ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		stderr := strings.ToLower(strings.TrimSpace(string(exitErr.Stderr)))
		if strings.Contains(stderr, "does not exist") ||
			strings.Contains(stderr, "not a valid object name") ||
			strings.Contains(stderr, "exists on disk, but not in") ||
			(exitErr.ExitCode() == 1 && stderr == "") {
			return false, nil
		}
	}
	return false, fmt.Errorf("git cat-file -e %q: %w", relPath, err)
}

func (s *gitIndexDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).ReadPrefix(relPath, maxBytes)
	}
	exists, err := s.Exists(relPath)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	readCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	cmd := exec.CommandContext(readCtx, "git", s.gitBaseArgs("cat-file", "blob", ":"+relPath)...)
	cmd.Dir = s.repoRoot
	cmd.Env = s.cmdEnv
	//Why: Route stdout through a capped io.Writer with RunWithContext instead of
	// io.ReadAll(StdoutPipe) before cmd.Wait so cancellation/WaitDelay cannot hang
	// if a descendant inherits stdout.
	stdoutBuf := &cappedPrefixWriter{
		maxBytes: maxBytes,
		onLimit:  cancel,
	}
	cmd.Stdout = stdoutBuf
	waitErr := procutil.RunWithContext(readCtx, cmd)
	if s.ctx != nil && s.ctx.Err() != nil {
		return nil, false, s.ctx.Err()
	}
	if waitErr != nil && !stdoutBuf.reachedLimit {
		return nil, false, waitErr
	}
	return stdoutBuf.buf.Bytes(), true, nil
}

type cappedPrefixWriter struct {
	buf          bytes.Buffer
	maxBytes     int64
	reachedLimit bool
	onLimit      func()
}

func (w *cappedPrefixWriter) Write(p []byte) (int, error) {
	if w.reachedLimit {
		return len(p), nil
	}
	rem := w.maxBytes - int64(w.buf.Len())
	if rem <= 0 {
		w.reachedLimit = true
		if w.onLimit != nil {
			w.onLimit()
		}
		return len(p), nil
	}
	if int64(len(p)) >= rem {
		_, _ = w.buf.Write(p[:rem])
		w.reachedLimit = true
		if w.onLimit != nil {
			w.onLimit()
		}
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

func checkTopRelativeMarkdownLinks(src commitDocSource, relPath string) ([]string, error) {
	data, exists, err := src.ReadPrefix(relPath, 64*1024)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	//Why: data is already bounded to a 64 KiB prefix by ReadPrefix; size the scanner buffer to
	// len(data)+1 and check scanner.Err() so a long first line (>64 KiB) cannot trigger
	// bufio.ErrTooLong and silently bypass bilingual top-of-file link verification.
	maxTok := len(data) + 1
	if maxTok < 64*1024 {
		maxTok = 64 * 1024
	}
	scanner.Buffer(make([]byte, 0, maxTok), maxTok)
	dir := path.Dir(relPath)
	var broken []string
	lineNum := 0
	for scanner.Scan() && lineNum < bilingualLinkScanLines {
		lineNum++
		matches := mdLinkPattern.FindAllStringSubmatch(scanner.Text(), -1)
		for _, m := range matches {
			rawTarget := strings.TrimSpace(m[1])
			if rawTarget == "" ||
				strings.HasPrefix(rawTarget, "http://") ||
				strings.HasPrefix(rawTarget, "https://") ||
				strings.HasPrefix(rawTarget, "mailto:") ||
				strings.HasPrefix(rawTarget, "#") {
				continue
			}
			// Strip optional #fragment and ?query before checking suffix/path.
			if hashIdx := strings.IndexByte(rawTarget, '#'); hashIdx >= 0 {
				rawTarget = rawTarget[:hashIdx]
			}
			if queryIdx := strings.IndexByte(rawTarget, '?'); queryIdx >= 0 {
				rawTarget = rawTarget[:queryIdx]
			}
			if !strings.HasSuffix(strings.ToLower(rawTarget), ".md") {
				continue
			}
			//Why: Reject root-absolute markdown links before path.Join(dir, rawTarget)
			// because path.Join("docs", "/README.md") silently resolves to "docs/README.md".
			if strings.HasPrefix(rawTarget, "/") {
				broken = append(broken, rawTarget)
				continue
			}
			var resolved string
			if dir == "." || dir == "" {
				resolved = path.Clean(rawTarget)
			} else {
				resolved = path.Clean(path.Join(dir, rawTarget))
			}
			if strings.HasPrefix(resolved, "../") || resolved == ".." || strings.HasPrefix(resolved, "/") {
				broken = append(broken, rawTarget)
				continue
			}
			exists, existsErr := src.Exists(resolved)
			if existsErr != nil {
				return nil, fmt.Errorf("check link target %q in %s: %w", rawTarget, relPath, existsErr)
			}
			if !exists {
				broken = append(broken, rawTarget)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan markdown links in %s: %w", relPath, err)
	}
	return broken, nil
}

func extractCommitMessage(ctx context.Context, root *security.SafeRoot, repoRoot, resolvedDir string, cmdEnv, commitArgs []string) (string, error) {
	// Why: Model Git's commit-message precedence and --cleanup=scissors semantics so an
	// ignored `-t/--template` or text after a scissors cut line cannot satisfy the
	// Docs-Reviewed trailer check when the real commit message lacks it. Track explicit
	// message source presence independently of content and fail closed on unreadable
	// explicit sources so unreadable `-F`/`-C`/`--amend --no-edit` never falls back to `-t`.
	var explicitParts []string
	var templateParts []string
	var trailerParts []string
	cleanupMode := ""
	hasExplicitSource := false
	hasAmend := false
	hasNoEdit := false

	addShortVal := func(ch byte, val string) error {
		switch ch {
		case 'm':
			hasExplicitSource = true
			explicitParts = append(explicitParts, val)
		case 'F':
			hasExplicitSource = true
			content, err := readCommitMsgFile(root, repoRoot, resolvedDir, val)
			if err != nil {
				return fmt.Errorf("git commit policy gate blocked commit: cannot inspect commit message file %q: %w", val, err)
			}
			explicitParts = append(explicitParts, content)
		case 't':
			if content, err := readCommitMsgFile(root, repoRoot, resolvedDir, val); err == nil && content != "" {
				templateParts = append(templateParts, content)
			}
		case 'C', 'c':
			hasExplicitSource = true
			content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, val)
			if err != nil {
				return fmt.Errorf("git commit policy gate blocked commit: cannot inspect reused commit message %q: %w", val, err)
			}
			explicitParts = append(explicitParts, content)
		}
		return nil
	}

	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if arg == "--" {
			break
		}
		flagPart, eqVal, hasEq := strings.Cut(arg, "=")
		canonFlag := canonicalizeCommitLongOption(flagPart)
		switch {
		case canonFlag == "--message" && !hasEq:
			hasExplicitSource = true
			if i+1 < len(commitArgs) {
				explicitParts = append(explicitParts, commitArgs[i+1])
				i++
			}
		case canonFlag == "--message" && hasEq:
			hasExplicitSource = true
			explicitParts = append(explicitParts, eqVal)
		case canonFlag == "--file" && !hasEq:
			hasExplicitSource = true
			if i+1 < len(commitArgs) {
				content, err := readCommitMsgFile(root, repoRoot, resolvedDir, commitArgs[i+1])
				if err != nil {
					return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect commit message file %q: %w", commitArgs[i+1], err)
				}
				explicitParts = append(explicitParts, content)
				i++
			} else {
				return "", fmt.Errorf("git commit policy gate blocked commit: --file requires a path argument")
			}
		case canonFlag == "--file" && hasEq:
			hasExplicitSource = true
			content, err := readCommitMsgFile(root, repoRoot, resolvedDir, eqVal)
			if err != nil {
				return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect commit message file %q: %w", eqVal, err)
			}
			explicitParts = append(explicitParts, content)
		case canonFlag == "--template" && !hasEq:
			if i+1 < len(commitArgs) {
				if content, err := readCommitMsgFile(root, repoRoot, resolvedDir, commitArgs[i+1]); err == nil && content != "" {
					templateParts = append(templateParts, content)
				}
				i++
			}
		case canonFlag == "--template" && hasEq:
			if content, err := readCommitMsgFile(root, repoRoot, resolvedDir, eqVal); err == nil && content != "" {
				templateParts = append(templateParts, content)
			}
		case (canonFlag == "--reuse-message" || canonFlag == "--reedit-message") && !hasEq:
			hasExplicitSource = true
			if i+1 < len(commitArgs) {
				content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, commitArgs[i+1])
				if err != nil {
					return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect reused commit message %q: %w", commitArgs[i+1], err)
				}
				explicitParts = append(explicitParts, content)
				i++
			} else {
				return "", fmt.Errorf("git commit policy gate blocked commit: %s requires a commit argument", canonFlag)
			}
		case (canonFlag == "--reuse-message" || canonFlag == "--reedit-message") && hasEq:
			hasExplicitSource = true
			content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, eqVal)
			if err != nil {
				return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect reused commit message %q: %w", eqVal, err)
			}
			explicitParts = append(explicitParts, content)
		case canonFlag == "--amend" && !hasEq:
			hasAmend = true
		case canonFlag == "--no-edit" && !hasEq:
			hasNoEdit = true
		case canonFlag == "--cleanup" && !hasEq:
			if i+1 < len(commitArgs) {
				cleanupMode = strings.ToLower(strings.TrimSpace(commitArgs[i+1]))
				i++
			}
		case canonFlag == "--cleanup" && hasEq:
			cleanupMode = strings.ToLower(strings.TrimSpace(eqVal))
		case canonFlag == "--trailer" && !hasEq:
			if i+1 < len(commitArgs) {
				trailerParts = append(trailerParts, commitArgs[i+1])
				i++
			}
		case canonFlag == "--trailer" && hasEq:
			trailerParts = append(trailerParts, eqVal)
		case (canonFlag == "--author" || canonFlag == "--date" || canonFlag == "--fixup" || canonFlag == "--squash" || canonFlag == "--pathspec-from-file") && !hasEq:
			//Why: Skip separate value tokens of other value-taking options so their
			// values are never misparsed as commit message flags.
			if i+1 < len(commitArgs) {
				i++
			}
		case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) >= 2:
			// Parse standalone or bundled short options (e.g. -am "msg", -aF file, -aC HEAD).
			shorts := arg[1:]
			for j := 0; j < len(shorts); j++ {
				ch := shorts[j]
				switch ch {
				case 'S', 'u':
					j = len(shorts) // remainder of token is optional attached value, not flags
				case 'm', 'F', 't', 'C', 'c':
					var val string
					if j+1 < len(shorts) {
						val = shorts[j+1:]
					} else if i+1 < len(commitArgs) {
						val = commitArgs[i+1]
						i++
					}
					if err := addShortVal(ch, val); err != nil {
						return "", err
					}
					j = len(shorts) // remainder consumed as option value
				}
			}
		}
	}

	if !hasExplicitSource && hasAmend && hasNoEdit {
		//Why: `git commit --amend --no-edit` reuses HEAD's message and ignores `-t/--template`.
		hasExplicitSource = true
		content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, "HEAD")
		if err != nil {
			return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect HEAD commit message for --amend --no-edit: %w", err)
		}
		explicitParts = append(explicitParts, content)
	}

	var bodyParts []string
	if hasExplicitSource {
		bodyParts = explicitParts
	} else {
		bodyParts = templateParts
	}
	body := strings.Join(bodyParts, "\n")
	if cleanupMode == "scissors" {
		body = stripGitScissorsTail(body)
	}
	if cleanupMode == "strip" || cleanupMode == "scissors" {
		commentPrefix := resolveGitCommentPrefix(ctx, repoRoot, resolvedDir, cmdEnv)
		body = stripGitCommentLines(body, commentPrefix)
	}
	if len(trailerParts) == 0 {
		return body, nil
	}
	if body == "" {
		return strings.Join(trailerParts, "\n"), nil
	}
	return body + "\n" + strings.Join(trailerParts, "\n"), nil
}

func stripGitScissorsTail(msg string) string {
	//Why: Match Git's scissors line independent of leading commentChar (e.g. '#', ';', etc.)
	// so a custom core.commentChar cannot smuggle a Docs-Reviewed trailer past the scissors cut.
	lines := strings.Split(msg, "\n")
	for i, line := range lines {
		if isGitScissorsLine(line) {
			return strings.Join(lines[:i], "\n")
		}
	}
	return msg
}

func isGitScissorsLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	// Git's scissors marker starts with a comment prefix (e.g. '#', ';', '//')
	// followed by whitespace and a dash-flanked ">8" bar ("---- >8 ----").
	idx := strings.Index(trimmed, ">8")
	if idx <= 0 {
		return false
	}
	left := strings.TrimRight(trimmed[:idx], " \t")
	right := strings.TrimSpace(trimmed[idx+2:])
	if !strings.HasSuffix(left, "----") || !strings.HasPrefix(right, "----") {
		return false
	}
	if strings.Trim(right, "-") != "" {
		return false
	}
	prefixPart := strings.TrimRight(left, "-")
	if prefixPart == "" || (!strings.HasSuffix(prefixPart, " ") && !strings.HasSuffix(prefixPart, "\t")) {
		return false
	}
	return strings.TrimSpace(prefixPart) != ""
}

func resolveGitCommentPrefix(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) string {
	// Check core.commentString first (Git >= 2.45), then core.commentChar; default "#".
	for _, key := range []string{"core.commentString", "core.commentChar"} {
		args := append([]string{}, security.SafeGitArgs(true)...)
		args = append(args, "-c", "safe.directory="+repoRoot)
		if resolvedDir != "" && resolvedDir != repoRoot {
			args = append(args, "-c", "safe.directory="+resolvedDir)
		}
		args = append(args, "config", "--get", key)
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = repoRoot
		cmd.Env = cmdEnv
		out, err := procutil.OutputWithContext(ctx, cmd)
		if err != nil {
			continue
		}
		val := strings.TrimRight(string(out), "\r\n")
		if val != "" && val != "auto" {
			return val
		}
	}
	return "#"
}

func stripGitCommentLines(msg, commentPrefix string) string {
	if commentPrefix == "" {
		commentPrefix = "#"
	}
	lines := strings.Split(msg, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(line, commentPrefix) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func readReusedCommitMessage(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("invalid commit reference %q", ref)
	}
	args := append([]string{}, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot)
	if resolvedDir != "" && resolvedDir != repoRoot {
		args = append(args, "-c", "safe.directory="+resolvedDir)
	}
	args = append(args, "log", "-1", "--format=%B", trimmed, "--")
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoRoot
	cmd.Env = cmdEnv
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("failed to read reused commit message for %q: %w", trimmed, err)
	}
	return string(out), nil
}

func readCommitMsgFile(root *security.SafeRoot, repoRoot, resolvedDir, filePath string) (string, error) {
	//Why: Never TrimSpace(filePath) before resolving; Git opens the exact raw path argument,
	// so trimming would inspect a different file than Git commits (e.g. " msg.txt " vs "msg.txt").
	if filePath == "" || filePath == "-" || strings.TrimSpace(filePath) == "" {
		return "", fmt.Errorf("commit message file %q cannot be statically inspected", filePath)
	}
	if root == nil {
		return "", fmt.Errorf("repository root unavailable for commit message file %q", filePath)
	}
	absPath := filePath
	if !filepath.IsAbs(absPath) {
		base := resolvedDir
		if base == "" {
			base = repoRoot
		}
		absPath = filepath.Join(base, filePath)
	}
	rel, err := filepath.Rel(repoRoot, filepath.Clean(absPath))
	if err != nil {
		return "", fmt.Errorf("commit message file %q cannot be resolved inside repository: %w", filePath, err)
	}
	cleanRel := filepath.ToSlash(filepath.Clean(rel))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", fmt.Errorf("commit message file %q is outside repository root", filePath)
	}
	b, err := security.ReadFileInRoot(root, cleanRel, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
		MaxBytes:        maxCommitMsgFileBytes,
	})
	if err != nil {
		return "", fmt.Errorf("cannot read commit message file %q: %w", filePath, err)
	}
	return string(b), nil
}

func hasTrailerLine(msg, trailer string) bool {
	target := strings.ToLower(strings.TrimSpace(trailer))
	if target == "" {
		return false
	}
	for _, line := range strings.Split(msg, "\n") {
		if strings.ToLower(strings.TrimSpace(line)) == target {
			return true
		}
	}
	return false
}

func isTestFilePath(relPath string) bool {
	slashed := strings.ToLower(filepath.ToSlash(relPath))
	base := path.Base(slashed)
	return strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.")
}

func checkBilingualDocsOnFiles(repoRoot string, files []string, policy GitCommitPolicy, project string) error {
	if len(files) == 0 {
		return nil
	}
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	root, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return fmt.Errorf("git commit policy gate: open repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fileSet := make(map[string]struct{}, len(files))
	for _, f := range files {
		fileSet[f] = struct{}{}
	}
	return checkBilingualDocsWithSource(&rootDocSource{root: root}, files, fileSet, eff)
}

func checkBilingualDocsWithSource(src commitDocSource, files []string, fileSet map[string]struct{}, eff effectiveGitCommitPolicy) error {
	// 5. Bilingual document parity check.
	if eff.requireBilingualParity {
		var missing []string
		for _, f := range files {
			siblings := bilingualSiblingCandidates(f)
			for _, sib := range siblings {
				if _, alreadyIncluded := fileSet[sib]; alreadyIncluded {
					continue
				}
				exists, existsErr := src.Exists(sib)
				if existsErr != nil {
					return fmt.Errorf("git commit policy gate: inspect sibling %q: %w", sib, existsErr)
				}
				if exists {
					missing = append(missing, fmt.Sprintf("%s (missing paired sibling %s)", f, sib))
				}
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("git commit policy gate blocked commit: bilingual documentation must be updated in pairs: %s", strings.Join(missing, "; "))
		}
	}

	// 6. Bilingual top-of-file language switch relative link check.
	if eff.checkBilingualLinks {
		var broken []string
		for _, f := range files {
			if !isBilingualMarkdownPath(f) {
				continue
			}
			// Skip deleted files.
			exists, existsErr := src.Exists(f)
			if existsErr != nil {
				return fmt.Errorf("git commit policy gate: inspect %q: %w", f, existsErr)
			}
			if !exists {
				continue
			}
			badLinks, linkErr := checkTopRelativeMarkdownLinks(src, f)
			if linkErr != nil {
				return fmt.Errorf("git commit policy gate: check links in %q: %w", f, linkErr)
			}
			for _, bl := range badLinks {
				broken = append(broken, fmt.Sprintf("%s -> %s", f, bl))
			}
		}
		if len(broken) > 0 {
			return fmt.Errorf("git commit policy gate blocked commit: broken top-of-file relative markdown links: %s", strings.Join(broken, "; "))
		}
	}
	return nil
}

// extractCommitPathspecs returns positional pathspec arguments passed to `git commit`
// (e.g. `git commit -m "msg" README.md` or `git commit -m "msg" -- docs/a.md`), which
// commit working-tree modifications directly without staging them in the index.
func extractCommitPathspecs(commitArgs []string) []string {
	var out []string
	afterDoubleDash := false
	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if afterDoubleDash {
			if strings.TrimSpace(arg) != "" {
				out = append(out, arg)
			}
			continue
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			// Skip the value of standalone or bundled flags that consume the next argument.
			if !strings.Contains(arg, "=") && commitOptionConsumesNextArg(arg) {
				i++
			}
			continue
		}
		if strings.TrimSpace(arg) != "" {
			out = append(out, arg)
		}
	}
	return out
}

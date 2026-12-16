package task

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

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

// isGitCommitCommand reports whether args invokes `git commit` (excluding --help/-h/--dry-run).
func isGitCommitCommand(args []string) (bool, []string) {
	for i, arg := range args {
		if arg == "--" {
			return false, nil
		}
		if strings.HasPrefix(arg, "-") {
			if arg == "--help" || arg == "-h" || arg == "--version" {
				return false, nil
			}
			continue
		}
		if !strings.EqualFold(arg, "commit") {
			return false, nil
		}
		subArgs := args[i+1:]
		parsed := parseGitCommitArgs(subArgs)
		if parsed.hasHelp || parsed.hasDryRun {
			return false, nil
		}
		return true, subArgs
	}
	return false, nil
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
	if commitHasPathspecFromFile(commitArgs) {
		return fmt.Errorf("git commit policy gate blocked commit: --pathspec-from-file is not permitted when git_commit_policy is enabled (stage files with git add or pass explicit pathspecs instead)")
	}

	// 1. Collect staged files (and tracked modified files when -a/--all is passed).
	stagedFiles, err := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--cached", "--name-only", "-z"})
	if err != nil {
		return fmt.Errorf("git commit policy gate: list staged files: %w", err)
	}
	parsedCommit := parseGitCommitArgs(commitArgs)
	if parsedCommit.hasAll {
		modified, modErr := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--name-only", "-z"})
		if modErr != nil {
			return fmt.Errorf("git commit policy gate: list modified files for -a/--all: %w", modErr)
		}
		stagedFiles = mergeUniqueSorted(stagedFiles, modified)
	}
	if pathspecs := parsedCommit.pathspecs; len(pathspecs) > 0 {
		diffArgs := append([]string{"diff", "--name-only", "-z", "HEAD", "--"}, pathspecs...)
		if psFiles, psErr := gitNameOnlyListInDir(ctx, resolvedDir, repoRoot, resolvedDir, cmdEnv, diffArgs); psErr == nil {
			stagedFiles = mergeUniqueSorted(stagedFiles, psFiles)
		} else {
			// Fallback: resolve explicit pathspecs directly relative to repoRoot (e.g. unborn HEAD).
			var normPS []string
			for _, p := range pathspecs {
				absP := p
				if !filepath.IsAbs(absP) {
					absP = filepath.Join(resolvedDir, p)
				}
				if rel, relErr := filepath.Rel(repoRoot, absP); relErr == nil {
					cleanRel := filepath.ToSlash(filepath.Clean(rel))
					if cleanRel != "." && cleanRel != ".." && !strings.HasPrefix(cleanRel, "../") {
						normPS = append(normPS, cleanRel)
					}
				}
			}
			stagedFiles = mergeUniqueSorted(stagedFiles, normPS)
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
			if !matchesAnyGlob(f, eff.docGlobs) && !strings.HasSuffix(strings.ToLower(f), ".md") {
				nonDoc = append(nonDoc, f)
			}
		}
		if len(nonDoc) > 0 {
			return fmt.Errorf("git commit policy gate blocked commit on documentation branch %q: non-documentation files staged: %s", branch, strings.Join(nonDoc, ", "))
		}
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return fmt.Errorf("git commit policy gate: open repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	stagedSet := make(map[string]struct{}, len(stagedFiles))
	for _, f := range stagedFiles {
		stagedSet[f] = struct{}{}
	}

	// 5 & 6. Bilingual document parity and top-of-file language switch relative link checks.
	if err := checkBilingualDocsInRoot(root, stagedFiles, stagedSet, eff); err != nil {
		return err
	}

	// 7. Public-surface code-to-doc alignment gate.
	if len(eff.publicSurfaceGlobs) > 0 {
		var publicTouched []string
		hasDocChange := false
		for _, f := range stagedFiles {
			if matchesAnyGlob(f, eff.docGlobs) {
				hasDocChange = true
			}
			if isTestFilePath(f) {
				continue
			}
			if matchesAnyGlob(f, eff.publicSurfaceGlobs) {
				publicTouched = append(publicTouched, f)
			}
		}
		if len(publicTouched) > 0 && !hasDocChange {
			commitMsg := extractCommitMessage(root, repoRoot, resolvedDir, commitArgs)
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

func gitNameOnlyList(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, subArgs []string) ([]string, error) {
	return gitNameOnlyListInDir(ctx, repoRoot, repoRoot, resolvedDir, cmdEnv, subArgs)
}

func gitNameOnlyListInDir(ctx context.Context, cmdDir, repoRoot, resolvedDir string, cmdEnv []string, subArgs []string) ([]string, error) {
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
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var files []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		s := strings.TrimSpace(string(raw))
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
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoRoot
	cmd.Env = cmdEnv
	out, err := cmd.Output()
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
	revOut, revErr := revCmd.Output()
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

func checkTopRelativeMarkdownLinks(root *os.Root, relPath string, stagedSet map[string]struct{}) ([]string, error) {
	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(io.LimitReader(f, 64*1024))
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
			// Strip optional #fragment
			if hashIdx := strings.IndexByte(rawTarget, '#'); hashIdx >= 0 {
				rawTarget = rawTarget[:hashIdx]
			}
			if !strings.HasSuffix(strings.ToLower(rawTarget), ".md") {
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
			if _, ok := stagedSet[resolved]; ok {
				if _, statErr := root.Stat(resolved); statErr == nil {
					continue
				}
			}
			if _, statErr := root.Stat(resolved); statErr != nil {
				broken = append(broken, rawTarget)
			}
		}
	}
	return broken, nil
}

func extractCommitMessage(root *os.Root, repoRoot, resolvedDir string, commitArgs []string) string {
	parsed := parseGitCommitArgs(commitArgs)
	parts := make([]string, 0, len(parsed.msgParts)+len(parsed.msgFiles))
	parts = append(parts, parsed.msgParts...)
	for _, f := range parsed.msgFiles {
		if content := readCommitMsgFile(root, repoRoot, resolvedDir, f); content != "" {
			parts = append(parts, content)
		}
	}
	return strings.Join(parts, "\n")
}

func readCommitMsgFile(root *os.Root, repoRoot, resolvedDir, filePath string) string {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" || trimmed == "-" || filepath.IsAbs(trimmed) {
		return ""
	}
	baseDir := resolvedDir
	if strings.TrimSpace(baseDir) == "" {
		baseDir = repoRoot
	}
	absPath := filepath.Join(baseDir, trimmed)
	rel, err := filepath.Rel(repoRoot, absPath)
	if err != nil {
		return ""
	}
	relSlash := filepath.ToSlash(filepath.Clean(rel))
	if relSlash == "." || relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return ""
	}
	f, err := root.Open(relSlash)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxCommitMsgFileBytes))
	if err != nil {
		return ""
	}
	return string(b)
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

func matchesAnyGlob(relPath string, globs []string) bool {
	slashed := filepath.ToSlash(relPath)
	for _, g := range globs {
		if matchGlob(strings.TrimSpace(g), slashed) {
			return true
		}
	}
	return false
}

// matchGlob matches slash-separated paths against patterns supporting *, ?, and ** (zero or more segments).
func matchGlob(pattern, target string) bool {
	if pattern == "" {
		return false
	}
	pSegs := strings.Split(filepath.ToSlash(pattern), "/")
	tSegs := strings.Split(filepath.ToSlash(target), "/")
	return matchGlobSegments(pSegs, tSegs)
}

func matchGlobSegments(pSegs, tSegs []string) bool {
	for len(pSegs) > 0 {
		if pSegs[0] == "**" {
			// Skip consecutive **
			for len(pSegs) > 1 && pSegs[1] == "**" {
				pSegs = pSegs[1:]
			}
			if len(pSegs) == 1 {
				return true
			}
			for i := 0; i <= len(tSegs); i++ {
				if matchGlobSegments(pSegs[1:], tSegs[i:]) {
					return true
				}
			}
			return false
		}
		if len(tSegs) == 0 {
			return false
		}
		ok, err := path.Match(pSegs[0], tSegs[0])
		if err != nil || !ok {
			return false
		}
		pSegs = pSegs[1:]
		tSegs = tSegs[1:]
	}
	return len(tSegs) == 0
}

func checkBilingualDocsOnFiles(repoRoot string, files []string, policy GitCommitPolicy, project string) error {
	if len(files) == 0 {
		return nil
	}
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return fmt.Errorf("git commit policy gate: open repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fileSet := make(map[string]struct{}, len(files))
	for _, f := range files {
		fileSet[f] = struct{}{}
	}
	return checkBilingualDocsInRoot(root, files, fileSet, eff)
}

func hasDocumentationFiles(files []string, policy GitCommitPolicy, project string) bool {
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	for _, f := range files {
		if matchesAnyGlob(f, eff.docGlobs) || isBilingualMarkdownPath(f) {
			return true
		}
	}
	return false
}

func checkBilingualDocsInRoot(root *os.Root, files []string, fileSet map[string]struct{}, eff effectiveGitCommitPolicy) error {
	// 5. Bilingual document parity check.
	if eff.requireBilingualParity {
		var missing []string
		for _, f := range files {
			siblings := bilingualSiblingCandidates(f)
			for _, sib := range siblings {
				if _, alreadyIncluded := fileSet[sib]; alreadyIncluded {
					continue
				}
				if _, statErr := root.Stat(sib); statErr == nil {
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
			if _, statErr := root.Stat(f); statErr != nil {
				continue
			}
			badLinks, linkErr := checkTopRelativeMarkdownLinks(root, f, fileSet)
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

func commitHasPathspecFromFile(commitArgs []string) bool {
	return parseGitCommitArgs(commitArgs).hasPathspecFromFile
}

type parsedGitCommitArgs struct {
	hasAll              bool
	hasHelp             bool
	hasDryRun           bool
	hasPathspecFromFile bool
	pathspecs           []string
	msgParts            []string
	msgFiles            []string
}

func parseGitCommitArgs(commitArgs []string) parsedGitCommitArgs {
	var out parsedGitCommitArgs
	afterDoubleDash := false
	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if afterDoubleDash {
			if strings.TrimSpace(arg) != "" {
				out.pathspecs = append(out.pathspecs, arg)
			}
			continue
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(arg, "--") {
			flagName, eqVal, hasEq := strings.Cut(arg, "=")
			// Also reject Git's long-flag prefix abbreviations for --pathspec-from-file (e.g. --pathspec-from-fil=...).
			if flagName == "--pathspec-from-file" || matchesDeniedLongFlag(arg, "--pathspec-from-file") {
				out.hasPathspecFromFile = true
			}
			switch flagName {
			case "--help":
				out.hasHelp = true
			case "--dry-run":
				out.hasDryRun = true
			case "--all":
				out.hasAll = true
			case "--message":
				if hasEq {
					out.msgParts = append(out.msgParts, eqVal)
				} else if i+1 < len(commitArgs) {
					i++
					out.msgParts = append(out.msgParts, commitArgs[i])
				}
			case "--file":
				if hasEq {
					out.msgFiles = append(out.msgFiles, eqVal)
				} else if i+1 < len(commitArgs) {
					i++
					out.msgFiles = append(out.msgFiles, commitArgs[i])
				}
			case "--trailer":
				if hasEq {
					out.msgParts = append(out.msgParts, eqVal)
				} else if i+1 < len(commitArgs) {
					i++
					out.msgParts = append(out.msgParts, commitArgs[i])
				}
			case "--reuse-message", "--reedit-message", "--template", "--author",
				"--date", "--cleanup", "--fixup", "--squash",
				"--pathspec-from-file":
				if !hasEq && i+1 < len(commitArgs) {
					i++
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				switch arg[j] {
				case 'h':
					out.hasHelp = true
				case 'a':
					out.hasAll = true
				case 'm':
					if j+1 < len(arg) {
						out.msgParts = append(out.msgParts, arg[j+1:])
					} else if i+1 < len(commitArgs) {
						i++
						out.msgParts = append(out.msgParts, commitArgs[i])
					}
					j = len(arg) // rest of token is message value
				case 'F':
					if j+1 < len(arg) {
						out.msgFiles = append(out.msgFiles, arg[j+1:])
					} else if i+1 < len(commitArgs) {
						i++
						out.msgFiles = append(out.msgFiles, commitArgs[i])
					}
					j = len(arg) // rest of token is file value
				case 'C', 'c', 't':
					if j+1 == len(arg) && i+1 < len(commitArgs) {
						i++
					}
					j = len(arg) // rest of token is option value
				case 'S', 'u':
					// Optional-value flags: accept only attached values (-SKEY, -uall)
					// and never consume the next argv token (which may be a pathspec or -m).
					j = len(arg)
				}
			}
			continue
		}
		if strings.TrimSpace(arg) != "" {
			out.pathspecs = append(out.pathspecs, arg)
		}
	}
	return out
}

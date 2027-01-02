package task

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// bilingualSiblingCandidates returns expected paired language sibling paths for
// README.md <-> README.zh-CN.md, docs/<x>.md <-> docs/<x>.zh-CN.md / docs/<x>.en.md.
func bilingualSiblingCandidates(relPath string) []string {
	slashed := filepath.ToSlash(relPath)
	lower := strings.ToLower(slashed)
	switch lower {
	case "readme.md":
		return []string{"README.zh-CN.md"}
	case "readme.zh-cn.md":
		return []string{"README.md"}
	}
	if !strings.HasPrefix(lower, "docs/") || !strings.HasSuffix(lower, ".md") {
		return nil
	}
	switch {
	case strings.HasSuffix(lower, ".zh-cn.md"):
		return []string{slashed[:len(slashed)-len(".zh-CN.md")] + ".md"}
	case strings.HasSuffix(lower, ".en.md"):
		return []string{slashed[:len(slashed)-len(".en.md")] + ".md"}
	default:
		base := slashed[:len(slashed)-len(".md")]
		return []string{base + ".zh-CN.md", base + ".en.md"}
	}
}

func isBilingualMarkdownPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	if lower == "readme.md" || lower == "readme.zh-cn.md" {
		return true
	}
	return strings.HasPrefix(lower, "docs/") && strings.HasSuffix(lower, ".md")
}

func checkTopRelativeMarkdownLinks(src commitDocSource, relPath string) ([]string, error) {
	_, broken, err := inspectTopRelativeMarkdownLinks(src, relPath)
	return broken, err
}

func inspectTopRelativeMarkdownLinks(src commitDocSource, relPath string) ([]string, []string, error) {
	data, exists, err := src.ReadPrefix(relPath, 64*1024)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return nil, nil, nil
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
	var validTargets []string
	var broken []string
	lineNum := 0
	for scanner.Scan() && lineNum < bilingualLinkScanLines {
		lineNum++
		for _, rawTarget := range extractMarkdownLinkTargets(scanner.Text()) {
			rawTarget = strings.TrimSpace(rawTarget)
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
				return nil, nil, fmt.Errorf("check link target %q in %s: %w", rawTarget, relPath, existsErr)
			}
			if !exists {
				broken = append(broken, rawTarget)
			} else {
				validTargets = append(validTargets, resolved)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan markdown links in %s: %w", relPath, err)
	}
	return validTargets, broken, nil
}

// extractMarkdownLinkTargets extracts CommonMark inline link destinations on a
// single line using github.com/yuin/goldmark's AST parser instead of hand-rolled
// backtick/angle-bracket/escape scanning.
func extractMarkdownLinkTargets(line string) []string {
	doc := goldmark.DefaultParser().Parse(text.NewReader([]byte(line)))
	var targets []string
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering && n.Kind() == ast.KindLink {
			link := n.(*ast.Link)
			if len(link.Destination) > 0 {
				targets = append(targets, string(util.UnescapePunctuations(link.Destination)))
			}
		}
		return ast.WalkContinue, nil
	})
	return targets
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

func checkBilingualDocsOnRef(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, ref string, files []string, policy GitCommitPolicy, project string) error {
	if len(files) == 0 {
		return nil
	}
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	fileSet := make(map[string]struct{}, len(files))
	for _, f := range files {
		fileSet[f] = struct{}{}
	}
	src := &gitIndexDocSource{
		ctx:         ctx,
		repoRoot:    repoRoot,
		resolvedDir: resolvedDir,
		refPrefix:   ref,
		cmdEnv:      cmdEnv,
	}
	return checkBilingualDocsWithSource(src, files, fileSet, eff)
}

func findExistingSiblings(src commitDocSource, sib string) ([]string, error) {
	if ci, ok := src.(caseInsensitiveSiblingFinder); ok {
		return ci.FindSiblingsCaseInsensitive(sib)
	}
	exists, err := src.Exists(sib)
	if err != nil || !exists {
		return nil, err
	}
	return []string{sib}, nil
}

func checkBilingualDocsWithSource(src commitDocSource, files []string, fileSet map[string]struct{}, eff effectiveGitCommitPolicy) error {
	// 5. Bilingual document parity check.
	if eff.requireBilingualParity {
		var missing []string
		for _, f := range files {
			siblings := bilingualSiblingCandidates(f)
			for _, sib := range siblings {
				actualSibs, existsErr := findExistingSiblings(src, sib)
				if existsErr != nil {
					return fmt.Errorf("git commit policy gate: inspect sibling %q: %w", sib, existsErr)
				}
				for _, actualSib := range actualSibs {
					if _, ok := fileSet[actualSib]; !ok {
						missing = append(missing, fmt.Sprintf("%s (missing paired sibling %s)", f, actualSib))
					}
				}
			}
		}
		if len(missing) > 0 {
			return errcode.Newf(errcode.PolicyBlocked, "git commit policy gate blocked commit: bilingual documentation must be updated in pairs: %s", strings.Join(missing, "; "))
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
			return errcode.Newf(errcode.PolicyBlocked, "git commit policy gate blocked commit: broken top-of-file relative markdown links: %s", strings.Join(broken, "; "))
		}
	}
	return nil
}

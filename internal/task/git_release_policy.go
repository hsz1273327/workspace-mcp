package task

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func isDesignDocPath(relPath string) bool {
	slashed := filepath.ToSlash(relPath)
	return strings.HasPrefix(slashed, "docs/design/") && strings.HasSuffix(strings.ToLower(slashed), ".md")
}

// evaluateGitReleasePolicy enforces control-plane release/tag guardrails across all
// managed repositories before `git_workflow(action="tag_create")` and
// `forge_workflow(action="create_release")`.
func (m *Manager) evaluateGitReleasePolicy(ctx context.Context, repoRoot, resolvedDir, project, targetRef, tag string) error {
	cmdEnv := security.SetEnvPairs(
		security.StripAmbientGitRepoEnv(m.output.FilterEnv(os.Environ())),
		security.SafeGitEnvPairs(),
	)
	return evaluateGitReleasePolicyWithEnv(ctx, repoRoot, resolvedDir, project, targetRef, tag, cmdEnv, m.controlPolicy.gitCommitPolicy)
}

func evaluateGitReleasePolicyWithEnv(ctx context.Context, repoRoot, resolvedDir, project, targetRef, tag string, cmdEnv []string, policy GitCommitPolicy) error {
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	if !eff.enabled {
		return nil
	}
	if !eff.blockReleaseWithDesignDocs && !eff.requireBilingualParity && !eff.checkBilingualLinks {
		return nil
	}

	ref, err := resolveReleaseTargetRef(ctx, repoRoot, resolvedDir, cmdEnv, targetRef, tag)
	if err != nil {
		return err
	}
	treeFiles, err := listGitTreeFiles(ctx, repoRoot, resolvedDir, cmdEnv, ref)
	if err != nil {
		return fmt.Errorf("git release policy gate: inspect target tree %q: %w", ref, err)
	}

	// 1. Retired docs/design/*.md cleanup gate at tag/release time.
	//Why: Active feature/fix/design branches legitimately hold in-progress milestone
	// contracts under docs/design/*.md, so enforcement is deferred until tag_create /
	// create_release rather than blocking normal development commits.
	if eff.blockReleaseWithDesignDocs {
		var leftover []string
		for _, f := range treeFiles {
			if isDesignDocPath(f) {
				leftover = append(leftover, f)
			}
		}
		if len(leftover) > 0 {
			sort.Strings(leftover)
			return fmt.Errorf(
				"git release policy gate blocked release/tag for ref %q: retired design docs still present (%s); archive and remove docs/design/*.md during review/ closure before tagging or releasing",
				ref,
				strings.Join(leftover, ", "),
			)
		}
	}

	// 2. Full-tree bilingual documentation parity and top-of-file switcher link gate.
	if eff.requireBilingualParity || eff.checkBilingualLinks {
		if err := checkReleaseBilingualDocs(ctx, repoRoot, resolvedDir, cmdEnv, ref, treeFiles, eff); err != nil {
			return err
		}
	}
	return nil
}

func resolveReleaseTargetRef(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, targetRef, tag string) (string, error) {
	ref := strings.TrimSpace(targetRef)
	if ref == "" {
		trimmedTag := strings.TrimSpace(tag)
		if trimmedTag != "" && !strings.HasPrefix(trimmedTag, "-") && !strings.ContainsAny(trimmedTag, "\r\n\x00") {
			//Why: When create_release omits target, prefer an existing local tag ref so
			// callers who tagged a release branch and switched back still validate the exact
			// commit tree being released; fall back to HEAD when the tag is created remotely.
			tagRef := "refs/tags/" + trimmedTag
			if gitRefExists(ctx, repoRoot, resolvedDir, cmdEnv, tagRef+"^{commit}") {
				ref = tagRef
			}
		}
	}
	if ref == "" {
		ref = "HEAD"
	}
	if strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\r\n\x00") {
		return "", fmt.Errorf("git release policy gate: invalid target ref %q", ref)
	}
	return ref, nil
}

func gitRefExists(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, refExpr string) bool {
	src := &gitIndexDocSource{ctx: ctx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	cmd := exec.Command("git", src.gitBaseArgs("rev-parse", "--verify", "--quiet", refExpr)...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	_, err := procutil.OutputWithContext(ctx, cmd)
	return err == nil
}

func listGitTreeFiles(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, ref string) ([]string, error) {
	src := &gitIndexDocSource{ctx: ctx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	cmd := exec.Command("git", src.gitBaseArgs("ls-tree", "-r", "-z", "--name-only", ref)...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("git ls-tree %q: %w", ref, err)
	}
	var files []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		files = append(files, filepath.ToSlash(string(raw)))
	}
	return files, nil
}

// gitTreeDocSource wraps gitIndexDocSource with an O(1) in-memory tree membership map
// so full-tree release link checks avoid spawning git cat-file per link target.
type gitTreeDocSource struct {
	indexSrc *gitIndexDocSource
	treeSet  map[string]struct{}
}

func (s *gitTreeDocSource) Exists(relPath string) (bool, error) {
	_, ok := s.treeSet[relPath]
	return ok, nil
}

func (s *gitTreeDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	if _, ok := s.treeSet[relPath]; !ok {
		return nil, false, nil
	}
	return s.indexSrc.ReadPrefix(relPath, maxBytes)
}

// bilingualRequiredBase returns the canonical base document required when a localized
// suffix sibling exists (e.g. README.zh-CN.md -> README.md, docs/x.en.md -> docs/x.md).
func bilingualRequiredBase(relPath string) (string, bool) {
	slashed := filepath.ToSlash(relPath)
	if slashed == "README.zh-CN.md" {
		return "README.md", true
	}
	if !strings.HasPrefix(slashed, "docs/") {
		return "", false
	}
	if strings.HasSuffix(slashed, ".zh-CN.md") {
		return strings.TrimSuffix(slashed, ".zh-CN.md") + ".md", true
	}
	if strings.HasSuffix(slashed, ".en.md") {
		return strings.TrimSuffix(slashed, ".en.md") + ".md", true
	}
	return "", false
}

func checkReleaseBilingualDocs(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, ref string, treeFiles []string, eff effectiveGitCommitPolicy) error {
	treeSet := make(map[string]struct{}, len(treeFiles))
	var bilingualDocs []string
	for _, f := range treeFiles {
		treeSet[f] = struct{}{}
		if isBilingualMarkdownPath(f) && !isDesignDocPath(f) {
			bilingualDocs = append(bilingualDocs, f)
		}
	}
	sort.Strings(bilingualDocs)

	if eff.requireBilingualParity {
		var missing []string
		for _, f := range bilingualDocs {
			if base, ok := bilingualRequiredBase(f); ok {
				if _, exists := treeSet[base]; !exists {
					missing = append(missing, fmt.Sprintf("%s (missing paired base %s)", f, base))
				}
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: orphan bilingual documentation found: %s", ref, strings.Join(missing, "; "))
		}
	}

	if eff.checkBilingualLinks {
		treeSrc := &gitTreeDocSource{
			indexSrc: &gitIndexDocSource{
				ctx:         ctx,
				repoRoot:    repoRoot,
				resolvedDir: resolvedDir,
				refPrefix:   ref,
				cmdEnv:      cmdEnv,
			},
			treeSet: treeSet,
		}
		var broken []string
		var missingSwitchers []string
		for _, f := range bilingualDocs {
			validTargets, badLinks, err := inspectTopRelativeMarkdownLinks(treeSrc, f)
			if err != nil {
				return fmt.Errorf("git release policy gate: check links in %q: %w", f, err)
			}
			for _, bl := range badLinks {
				broken = append(broken, fmt.Sprintf("%s -> %s", f, bl))
			}
			var existingSiblings []string
			for _, sib := range bilingualSiblingCandidates(f) {
				if _, ok := treeSet[sib]; ok {
					existingSiblings = append(existingSiblings, sib)
				}
			}
			if len(existingSiblings) > 0 {
				hasSwitcher := false
				for _, sib := range existingSiblings {
					if slices.Contains(validTargets, sib) {
						hasSwitcher = true
						break
					}
				}
				if !hasSwitcher {
					missingSwitchers = append(missingSwitchers, fmt.Sprintf("%s (missing top-of-file language switcher link to %s)", f, strings.Join(existingSiblings, " or ")))
				}
			}
		}
		if len(broken) > 0 {
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: broken top-of-file relative markdown links: %s", ref, strings.Join(broken, "; "))
		}
		if len(missingSwitchers) > 0 {
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: paired bilingual docs missing top-of-file language switcher: %s", ref, strings.Join(missingSwitchers, "; "))
		}
	}
	return nil
}

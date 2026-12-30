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
	lower := strings.ToLower(filepath.ToSlash(relPath))
	return strings.HasPrefix(lower, "docs/design/") && strings.HasSuffix(lower, ".md")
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

	//Why: Guard against nested-repository work_dir bypass where resolvedDir points to a
	// subdirectory with its own .git while repoRoot is the outer repository.
	if err := ensureSameGitTopLevel(ctx, repoRoot, resolvedDir, cmdEnv); err != nil {
		return fmt.Errorf("git release policy gate: %w", err)
	}

	displayRef, commitOID, err := resolveReleaseCommitOID(ctx, repoRoot, resolvedDir, cmdEnv, targetRef, tag)
	if err != nil {
		return err
	}
	treeFiles, err := listGitTreeFiles(ctx, repoRoot, resolvedDir, cmdEnv, commitOID)
	if err != nil {
		return fmt.Errorf("git release policy gate: inspect target tree %q (%s): %w", displayRef, commitOID, err)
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
				displayRef,
				strings.Join(leftover, ", "),
			)
		}
	}

	// 2. Full-tree bilingual documentation parity and top-of-file switcher link gate.
	if eff.requireBilingualParity || eff.checkBilingualLinks {
		if err := checkReleaseBilingualDocs(ctx, repoRoot, resolvedDir, cmdEnv, displayRef, commitOID, treeFiles, eff); err != nil {
			return err
		}
	}
	return nil
}

// validateReleaseRefSyntax rejects revspec metacharacters (such as HEAD:docs subtree
// syntax, ranges, or parent/reflog modifiers) so release policy always resolves a whole
// commit tree rather than a subtree or ambiguous expression.
func validateReleaseRefSyntax(ref, label string) error {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\r\n\x00:~^@{") || strings.Contains(ref, "..") {
		return fmt.Errorf("git release policy gate: invalid %s %q (must be a plain branch, tag, or commit SHA)", label, ref)
	}
	return nil
}

// resolveReleaseCommitOID resolves the release/tag target once to an immutable commit OID.
// For create_release (tag != ""), omitting target requires refs/tags/<tag> to exist locally
// instead of silently falling back to HEAD, which could diverge from the remote release target.
func resolveReleaseCommitOID(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, targetRef, tag string) (string, string, error) {
	ref := strings.TrimSpace(targetRef)
	trimmedTag := strings.TrimSpace(tag)
	if ref != "" {
		if err := validateReleaseRefSyntax(ref, "target ref"); err != nil {
			return "", "", err
		}
	} else if trimmedTag != "" {
		if err := validateReleaseRefSyntax(trimmedTag, "tag"); err != nil {
			return "", "", err
		}
		ref = "refs/tags/" + trimmedTag
	} else {
		ref = "HEAD"
	}

	src := &gitIndexDocSource{ctx: ctx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	cmd := exec.Command("git", src.gitBaseArgs("rev-parse", "--verify", "--quiet", ref+"^{commit}")...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if trimmedTag != "" && strings.TrimSpace(targetRef) == "" {
			return "", "", fmt.Errorf(
				"git release policy gate blocked release for tag %q: local tag %q could not be resolved to a commit (create or fetch the tag locally, or specify an explicit target ref): %w",
				trimmedTag,
				ref,
				err,
			)
		}
		return "", "", fmt.Errorf("git release policy gate: resolve commit for ref %q: %w", ref, err)
	}
	oid := strings.TrimSpace(string(out))
	if oid == "" {
		return "", "", fmt.Errorf("git release policy gate: empty commit OID for ref %q", ref)
	}
	return ref, oid, nil
}

func listGitTreeFiles(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, commitOID string) ([]string, error) {
	src := &gitIndexDocSource{ctx: ctx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	cmd := exec.Command("git", src.gitBaseArgs("ls-tree", "-r", "-z", "--name-only", commitOID)...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("git ls-tree %q: %w", commitOID, err)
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
	//Why: treeSet already proves relPath exists in the immutable commitOID tree, so read the
	// blob prefix directly without a redundant gitIndexDocSource.Exists subprocess.
	data, err := s.indexSrc.readBlobPrefix(relPath, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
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

func checkReleaseBilingualDocs(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, displayRef, commitOID string, treeFiles []string, eff effectiveGitCommitPolicy) error {
	treeSet := make(map[string]struct{}, len(treeFiles))
	var bilingualDocs []string
	for _, f := range treeFiles {
		treeSet[f] = struct{}{}
		//Why: Milestone contracts under docs/design/*.md are internal single-language specs
		// governed by block_release_with_design_docs rather than bilingual user-facing docs.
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
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: orphan bilingual documentation found: %s", displayRef, strings.Join(missing, "; "))
		}
	}

	if eff.checkBilingualLinks {
		treeSrc := &gitTreeDocSource{
			indexSrc: &gitIndexDocSource{
				ctx:         ctx,
				repoRoot:    repoRoot,
				resolvedDir: resolvedDir,
				refPrefix:   commitOID,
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
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: broken top-of-file relative markdown links: %s", displayRef, strings.Join(broken, "; "))
		}
		if len(missingSwitchers) > 0 {
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: paired bilingual docs missing top-of-file language switcher: %s", displayRef, strings.Join(missingSwitchers, "; "))
		}
	}
	return nil
}

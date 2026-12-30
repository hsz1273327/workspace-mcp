package task

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type remoteRefResolverFunc func(ctx context.Context, refs ...string) (map[string]string, error)

var (
	maxReleaseTreeListBytes int64 = 16 << 20
	maxReleaseTreeEntries         = 100000
	maxReleaseBilingualDocs       = 2000
	maxReleaseLsRemoteBytes int64 = 8 << 20
)

func isDesignDocPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	return strings.HasPrefix(lower, "docs/design/") && strings.HasSuffix(lower, ".md")
}

// evaluateGitReleasePolicy enforces control-plane release/tag guardrails across all
// managed repositories before `git_workflow(action="tag_create")` and
// `forge_workflow(action="create_release")`. Returns the validated immutable commit OID
// (or empty string when the policy is disabled).
func (m *Manager) evaluateGitReleasePolicy(ctx context.Context, repoRoot, resolvedDir, project, targetRef, tag string) (string, error) {
	cmdEnv := security.SetEnvPairs(
		security.StripAmbientGitRepoEnv(m.output.FilterEnv(os.Environ())),
		security.SafeGitEnvPairs(),
	)
	var lsRemoteFn remoteRefResolverFunc
	if strings.TrimSpace(tag) != "" {
		lsRemoteFn = func(lsCtx context.Context, refs ...string) (map[string]string, error) {
			return m.runGitLsRemoteBounded(lsCtx, project, repoRoot, resolvedDir, refs...)
		}
	}
	return evaluateGitReleasePolicyWithEnv(ctx, repoRoot, resolvedDir, project, targetRef, tag, cmdEnv, m.controlPolicy.gitCommitPolicy, lsRemoteFn)
}

func (m *Manager) runGitLsRemoteBounded(ctx context.Context, project, repoRoot, resolvedDir string, refs ...string) (map[string]string, error) {
	args := append([]string{"ls-remote", "--", "origin"}, refs...)
	finalArgs, cmdEnv, creds, err := m.prepareControlGitExec(project, repoRoot, resolvedDir, args, true)
	if err != nil {
		return nil, err
	}
	effTimeout := clampTimeout(30*time.Second, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	return execGitLsRemoteBounded(ctx, resolvedDir, finalArgs, cmdEnv, creds, effTimeout)
}

func execGitLsRemoteBounded(ctx context.Context, resolvedDir string, finalArgs, cmdEnv []string, creds *ControlCredentials, timeout time.Duration) (map[string]string, error) {
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	lsCtx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()
	cmd := exec.Command("git", finalArgs...)
	cmd.Dir = resolvedDir
	cmd.Env = gitCLocaleEnv(cmdEnv)
	//Why: Capture stdout separately from stderr through a strict bounded writer and fail
	// closed on truncation so large remote ref listings never drop matching refs silently
	// or mix stderr diagnostics into machine-parsed ls-remote lines.
	stdoutBuf := &cappedPrefixWriter{maxBytes: maxReleaseLsRemoteBytes, onLimit: cancel}
	stderrBuf := &cappedPrefixWriter{maxBytes: 8 << 10}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf
	waitErr := procutil.RunWithContext(lsCtx, cmd)
	if baseCtx.Err() != nil {
		return nil, baseCtx.Err()
	}
	if stdoutBuf.reachedLimit {
		return nil, fmt.Errorf("git ls-remote origin output exceeded %d byte cap", maxReleaseLsRemoteBytes)
	}
	if waitErr != nil {
		errBytes := bytes.TrimSpace(stderrBuf.buf.Bytes())
		if creds != nil && len(errBytes) > 0 {
			errBytes = creds.RedactSecrets(errBytes)
		}
		if len(errBytes) > 0 {
			return nil, fmt.Errorf("git ls-remote origin failed: %s", string(errBytes))
		}
		return nil, fmt.Errorf("git ls-remote origin failed: %w", waitErr)
	}
	return parseGitLsRemoteOutput(stdoutBuf.buf.String()), nil
}

func evaluateGitReleasePolicyWithEnv(ctx context.Context, repoRoot, resolvedDir, project, targetRef, tag string, cmdEnv []string, policy GitCommitPolicy, lsRemoteFn remoteRefResolverFunc) (string, error) {
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	if !eff.enabled {
		return "", nil
	}

	//Why: Guard against nested-repository work_dir bypass where resolvedDir points to a
	// subdirectory with its own .git while repoRoot is the outer repository.
	if err := ensureSameGitTopLevel(ctx, repoRoot, resolvedDir, cmdEnv); err != nil {
		return "", fmt.Errorf("git release policy gate: %w", err)
	}

	displayRef, commitOID, err := resolveReleaseCommitOID(ctx, repoRoot, resolvedDir, cmdEnv, targetRef, tag)
	if err != nil {
		return "", err
	}

	//Why: Even when all three document-specific flags are disabled via per-project override,
	// still resolve and pin the immutable commit OID and enforce remote alignment for
	// create_release so the control-plane release gate never fails open.
	if eff.blockReleaseWithDesignDocs || eff.requireBilingualParity || eff.checkBilingualLinks {
		treeFiles, treeOIDs, err := listGitTreeFiles(ctx, repoRoot, resolvedDir, cmdEnv, commitOID)
		if err != nil {
			return "", fmt.Errorf("git release policy gate: inspect target tree %q (%s): %w", displayRef, commitOID, err)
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
				return "", fmt.Errorf(
					"git release policy gate blocked release/tag for ref %q: retired design docs still present (%s); archive and remove docs/design/*.md during review/ closure before tagging or releasing",
					displayRef,
					strings.Join(leftover, ", "),
				)
			}
		}

		// 2. Full-tree bilingual documentation parity and top-of-file switcher link gate.
		if eff.requireBilingualParity || eff.checkBilingualLinks {
			if err := checkReleaseBilingualDocs(ctx, repoRoot, resolvedDir, cmdEnv, displayRef, commitOID, treeFiles, treeOIDs, eff); err != nil {
				return "", err
			}
		}
	}

	//Why: Run remote alignment after fast local tree checks so dirty trees fail without
	// network round-trips, while forge create_release (tag != "") still fails closed if
	// origin is missing or remote refs diverge from the validated local commit OID.
	if strings.TrimSpace(tag) != "" {
		if err := verifyRemoteReleaseAlignment(ctx, repoRoot, resolvedDir, cmdEnv, targetRef, tag, commitOID, lsRemoteFn); err != nil {
			return "", err
		}
	}
	return commitOID, nil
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

func resolveLocalCommitOIDStrict(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, ref string) (string, bool, error) {
	src := &gitIndexDocSource{ctx: ctx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	cmd := exec.Command("git", src.gitBaseArgs("rev-parse", "--verify", "--quiet", ref+"^{commit}")...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return "", false, nil
		}
		return "", false, err
	}
	oid := strings.TrimSpace(string(out))
	if oid == "" {
		return "", false, nil
	}
	return oid, true, nil
}

// resolveReleaseCommitOID resolves the release/tag target once to an immutable commit OID.
// For create_release (tag != ""), omitting target requires refs/tags/<tag> to exist locally
// instead of silently falling back to HEAD, and specifying target while refs/tags/<tag>
// already exists locally requires both to resolve to the same commit OID.
func resolveReleaseCommitOID(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, targetRef, tag string) (string, string, error) {
	ref := strings.TrimSpace(targetRef)
	trimmedTag := strings.TrimSpace(tag)
	if trimmedTag != "" {
		if err := validateReleaseRefSyntax(trimmedTag, "tag"); err != nil {
			return "", "", err
		}
	}
	if ref != "" {
		if err := validateReleaseRefSyntax(ref, "target ref"); err != nil {
			return "", "", err
		}
	} else if trimmedTag != "" {
		ref = "refs/tags/" + trimmedTag
	} else {
		ref = "HEAD"
	}

	oid, found, err := resolveLocalCommitOIDStrict(ctx, repoRoot, resolvedDir, cmdEnv, ref)
	if err != nil {
		return "", "", fmt.Errorf("git release policy gate: resolve commit for ref %q: %w", ref, err)
	}
	if !found {
		if trimmedTag != "" && strings.TrimSpace(targetRef) == "" {
			return "", "", fmt.Errorf(
				"git release policy gate blocked release for tag %q: local tag %q could not be resolved to a commit (create or fetch the tag locally, or specify an explicit target ref)",
				trimmedTag,
				ref,
			)
		}
		return "", "", fmt.Errorf("git release policy gate: ref %q could not be resolved to a local commit", ref)
	}

	if trimmedTag != "" && strings.TrimSpace(targetRef) != "" {
		tagRef := "refs/tags/" + trimmedTag
		tagOID, tagFound, tagErr := resolveLocalCommitOIDStrict(ctx, repoRoot, resolvedDir, cmdEnv, tagRef)
		if tagErr != nil {
			return "", "", fmt.Errorf("git release policy gate: check existing local tag %q: %w", tagRef, tagErr)
		}
		if tagFound && tagOID != oid {
			return "", "", fmt.Errorf(
				"git release policy gate blocked release for tag %q: existing local tag %q (%s) conflicts with target %q (%s)",
				trimmedTag,
				tagRef,
				tagOID,
				ref,
				oid,
			)
		}
	}
	return ref, oid, nil
}

func hasOriginRemote(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) (bool, error) {
	src := &gitIndexDocSource{ctx: ctx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	//Why: Restrict lookup to repo-local .git/config (--local) to match the local remote boundary
	// enforced by validateRepoRemotesMatchProject so global/system remote.origin.url entries
	// cannot bypass the fail-closed origin gate.
	cmd := exec.Command("git", src.gitBaseArgs("config", "--local", "--get", "remote.origin.url")...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return false, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return false, nil
		}
		return false, fmt.Errorf("check remote.origin.url: %w", err)
	}
	return strings.TrimSpace(string(out)) != "", nil
}

func parseGitLsRemoteOutput(out string) map[string]string {
	refs := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			refs[fields[1]] = fields[0]
		}
	}
	return refs
}

// resolveRemoteTargetSpec classifies a validated local target ref via git rev-parse
// --symbolic-full-name so verifyRemoteReleaseAlignment queries the matching remote
// namespace (branch, tag, or commit-SHA scan) instead of assuming refs/heads/<target>.
func resolveRemoteTargetSpec(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, targetRef, tag string) (string, []string, bool, error) {
	src := &gitIndexDocSource{ctx: ctx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	cmd := exec.Command("git", src.gitBaseArgs("rev-parse", "--symbolic-full-name", targetRef)...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", nil, false, ctx.Err()
		}
		return "", nil, false, fmt.Errorf("git release policy gate: classify target ref %q: %w", targetRef, err)
	}
	symbolic := strings.TrimSpace(string(out))
	switch {
	case symbolic == "" || symbolic == "HEAD":
		//Why: Raw commit SHAs yield "" and detached HEAD yields "HEAD"; scan remote
		// branch and tag tips on origin to verify the commit is already published remotely.
		return "", []string{"refs/heads/*", "refs/tags/*"}, true, nil
	case strings.HasPrefix(symbolic, "refs/heads/"):
		return symbolic, []string{symbolic}, false, nil
	case strings.HasPrefix(symbolic, "refs/remotes/origin/"):
		branchRef := "refs/heads/" + strings.TrimPrefix(symbolic, "refs/remotes/origin/")
		return branchRef, []string{branchRef}, false, nil
	case strings.HasPrefix(symbolic, "refs/tags/"):
		return symbolic, []string{symbolic, symbolic + "^{}"}, false, nil
	default:
		return "", nil, false, fmt.Errorf(
			"git release policy gate blocked release for tag %q: target ref %q resolves to unsupported namespace %q",
			tag,
			targetRef,
			symbolic,
		)
	}
}

func verifyRemoteReleaseAlignment(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, targetRef, tag, localCommitOID string, lsRemoteFn remoteRefResolverFunc) error {
	trimmedTag := strings.TrimSpace(tag)
	trimmedTarget := strings.TrimSpace(targetRef)
	hasOrigin, err := hasOriginRemote(ctx, repoRoot, resolvedDir, cmdEnv)
	if err != nil {
		return fmt.Errorf("git release policy gate: %w", err)
	}
	//Why: create_release publishes to a remote forge via --repo <slug> even when the local
	// clone has no origin remote; skipping remote verification would fail open and allow
	// releasing against an already-existing dirty remote tag.
	if !hasOrigin {
		return fmt.Errorf(
			"git release policy gate blocked release for tag %q: origin remote is not configured, cannot verify remote tag/branch alignment before forge release",
			trimmedTag,
		)
	}
	if lsRemoteFn == nil {
		return fmt.Errorf("git release policy gate: remote ref verifier unavailable for origin")
	}

	tagRef := "refs/tags/" + trimmedTag
	peeledTagRef := tagRef + "^{}"
	queryRefs := []string{tagRef, peeledTagRef}
	remoteTargetRef := ""
	isCommitTarget := false
	if trimmedTarget != "" {
		var targetQueries []string
		var specErr error
		remoteTargetRef, targetQueries, isCommitTarget, specErr = resolveRemoteTargetSpec(ctx, repoRoot, resolvedDir, cmdEnv, trimmedTarget, trimmedTag)
		if specErr != nil {
			return specErr
		}
		queryRefs = append(queryRefs, targetQueries...)
	}
	remoteRefs, err := lsRemoteFn(ctx, queryRefs...)
	if err != nil {
		return fmt.Errorf("git release policy gate: verify remote refs on origin before release: %w", err)
	}

	remoteTagOID := remoteRefs[peeledTagRef]
	if remoteTagOID == "" {
		remoteTagOID = remoteRefs[tagRef]
	}
	if remoteTagOID != "" {
		if remoteTagOID != localCommitOID {
			return fmt.Errorf(
				"git release policy gate blocked release for tag %q: remote tag %q on origin (%s) differs from local validated commit (%s); fetch and reconcile before releasing",
				trimmedTag,
				tagRef,
				remoteTagOID,
				localCommitOID,
			)
		}
		//Why: Only return early when target was omitted; if an explicit targetRef was supplied,
		// still verify that remote target ref exists and matches localCommitOID.
		if trimmedTarget == "" {
			return nil
		}
	} else if trimmedTarget == "" {
		return fmt.Errorf(
			"git release policy gate blocked release for tag %q: tag %q is not pushed to origin and no explicit target ref was provided; push the tag to origin or specify an explicit target ref",
			trimmedTag,
			tagRef,
		)
	}
	if isCommitTarget {
		for _, oid := range remoteRefs {
			if oid == localCommitOID {
				return nil
			}
		}
		return fmt.Errorf(
			"git release policy gate blocked release for tag %q: target commit %q (%s) does not match any branch or tag on origin; push the target branch or tag before releasing",
			trimmedTag,
			trimmedTarget,
			localCommitOID,
		)
	}

	remoteTargetOID := remoteRefs[remoteTargetRef]
	if strings.HasPrefix(remoteTargetRef, "refs/tags/") {
		if peeled := remoteRefs[remoteTargetRef+"^{}"]; peeled != "" {
			remoteTargetOID = peeled
		}
	}
	//Why: Require the remote target ref to exist on origin (not merely "if present, match");
	// an absent remote branch or tag would fail open on unpushed or mistyped release targets.
	if remoteTargetOID == "" {
		return fmt.Errorf(
			"git release policy gate blocked release for tag %q: remote target ref %q does not exist on origin; push the target ref before releasing",
			trimmedTag,
			remoteTargetRef,
		)
	}
	if remoteTargetOID != localCommitOID {
		return fmt.Errorf(
			"git release policy gate blocked release for tag %q: remote target ref %q on origin (%s) differs from local validated commit (%s); push or fetch before releasing",
			trimmedTag,
			remoteTargetRef,
			remoteTargetOID,
			localCommitOID,
		)
	}
	return nil
}

func listGitTreeFiles(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, commitOID string) ([]string, map[string]string, error) {
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	readCtx, cancel := context.WithCancel(baseCtx)
	defer cancel()
	src := &gitIndexDocSource{ctx: baseCtx, repoRoot: repoRoot, resolvedDir: resolvedDir, cmdEnv: cmdEnv}
	cmd := exec.Command("git", src.gitBaseArgs("ls-tree", "-r", "-z", commitOID)...)
	cmd.Dir = repoRoot
	cmd.Env = gitCLocaleEnv(cmdEnv)
	//Why: Bound full-tree ls-tree stdout bytes and entry count fail-closed so oversized or
	// hostile repositories cannot exhaust control-plane memory during release/tag checks.
	stdoutBuf := &cappedPrefixWriter{maxBytes: maxReleaseTreeListBytes, onLimit: cancel}
	cmd.Stdout = stdoutBuf
	waitErr := procutil.RunWithContext(readCtx, cmd)
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if stdoutBuf.reachedLimit {
		return nil, nil, fmt.Errorf("git ls-tree %q exceeded %d byte cap", commitOID, maxReleaseTreeListBytes)
	}
	if waitErr != nil {
		return nil, nil, fmt.Errorf("git ls-tree %q: %w", commitOID, waitErr)
	}
	var files []string
	fileOIDs := make(map[string]string)
	for _, raw := range bytes.Split(stdoutBuf.buf.Bytes(), []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		meta, pathPart, ok := strings.Cut(string(raw), "\t")
		if !ok {
			return nil, nil, fmt.Errorf("unexpected git ls-tree entry %q", string(raw))
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			return nil, nil, fmt.Errorf("unexpected git ls-tree metadata %q", meta)
		}
		mode, objType, oid := fields[0], fields[1], fields[2]
		//Why: Accept only regular file blobs (100644/100755) so symlinks (120000) and
		// gitlinks (160000) cannot satisfy release-tree bilingual or link checks.
		if objType != "blob" || !isRegularGitFileMode(mode) {
			continue
		}
		p := filepath.ToSlash(pathPart)
		files = append(files, p)
		if len(files) > maxReleaseTreeEntries {
			return nil, nil, fmt.Errorf("git ls-tree %q exceeded max entries (%d)", commitOID, maxReleaseTreeEntries)
		}
		fileOIDs[p] = oid
	}
	return files, fileOIDs, nil
}

// gitTreeDocSource wraps gitIndexDocSource with an O(1) in-memory regular-file OID map
// and batched blob prefix cache so full-tree release link checks avoid per-file git spawns.
type gitTreeDocSource struct {
	indexSrc   *gitIndexDocSource
	treeOIDs   map[string]string
	prefetched map[string][]byte
}

func (s *gitTreeDocSource) Exists(relPath string) (bool, error) {
	_, ok := s.treeOIDs[relPath]
	return ok, nil
}

func (s *gitTreeDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	oid, ok := s.treeOIDs[relPath]
	if !ok {
		return nil, false, nil
	}
	if s.prefetched != nil {
		if data, hit := s.prefetched[oid]; hit {
			if int64(len(data)) > maxBytes {
				return data[:maxBytes], true, nil
			}
			return data, true, nil
		}
	}
	//Why: treeOIDs already proves relPath is a regular-file blob in the immutable commitOID
	// tree and stores its exact OID, avoiding an extra ls-tree/batch-check per markdown file.
	data, err := s.indexSrc.readBlobPrefixByOID(oid, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// bilingualRequiredBase returns the canonical base document required when a localized
// suffix sibling exists (e.g. README.zh-CN.md -> README.md, docs/x.en.md -> docs/x.md).
func bilingualRequiredBase(relPath string) (string, bool) {
	slashed := filepath.ToSlash(relPath)
	lower := strings.ToLower(slashed)
	if lower == "readme.zh-cn.md" {
		return "README.md", true
	}
	if !strings.HasPrefix(lower, "docs/") {
		return "", false
	}
	if strings.HasSuffix(lower, ".zh-cn.md") {
		return slashed[:len(slashed)-len(".zh-CN.md")] + ".md", true
	}
	if strings.HasSuffix(lower, ".en.md") {
		return slashed[:len(slashed)-len(".en.md")] + ".md", true
	}
	return "", false
}

func checkReleaseBilingualDocs(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, displayRef, commitOID string, treeFiles []string, treeOIDs map[string]string, eff effectiveGitCommitPolicy) error {
	lowerTreeMap := make(map[string]string, len(treeFiles))
	var bilingualDocs []string
	for _, f := range treeFiles {
		lowerTreeMap[strings.ToLower(f)] = f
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
				if _, exists := lowerTreeMap[strings.ToLower(base)]; !exists {
					missing = append(missing, fmt.Sprintf("%s (missing paired base %s)", f, base))
				}
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: orphan bilingual documentation found: %s", displayRef, strings.Join(missing, "; "))
		}
	}

	if eff.checkBilingualLinks {
		if len(bilingualDocs) > maxReleaseBilingualDocs {
			return fmt.Errorf("git release policy gate blocked release/tag for ref %q: bilingual markdown document count (%d) exceeds cap (%d)", displayRef, len(bilingualDocs), maxReleaseBilingualDocs)
		}
		indexSrc := &gitIndexDocSource{
			ctx:         ctx,
			repoRoot:    repoRoot,
			resolvedDir: resolvedDir,
			refPrefix:   commitOID,
			cmdEnv:      cmdEnv,
		}
		oids := make([]string, 0, len(bilingualDocs))
		for _, f := range bilingualDocs {
			if oid := treeOIDs[f]; oid != "" {
				oids = append(oids, oid)
			}
		}
		//Why: Prefetch all inspected markdown blob prefixes in a single `git cat-file --batch`
		// subprocess so release-gate latency stays O(1) processes instead of O(N docs).
		prefetched, err := indexSrc.batchReadBlobPrefixes(oids, 64*1024)
		if err != nil {
			return fmt.Errorf("git release policy gate: batch-read markdown docs for ref %q: %w", displayRef, err)
		}
		treeSrc := &gitTreeDocSource{
			indexSrc:   indexSrc,
			treeOIDs:   treeOIDs,
			prefetched: prefetched,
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
				if canonical, ok := lowerTreeMap[strings.ToLower(sib)]; ok {
					existingSiblings = append(existingSiblings, canonical)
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

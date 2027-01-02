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

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// ValidatedReleaseTarget is an immutable proof value returned by evaluateGitReleasePolicy.
// Unexported fields ensure callers cannot forge a validated target without running the
// control-plane release policy gate; consumers pin execution targets to CommitOID() when
// PolicyEnabled() is true instead of passing raw caller-supplied refs downstream.
type ValidatedReleaseTarget struct {
	policyEnabled  bool
	commitOID      string
	remoteVerified bool
}

// PolicyEnabled reports whether the control-plane release policy gate was active for the repo.
func (t ValidatedReleaseTarget) PolicyEnabled() bool { return t.policyEnabled }

// CommitOID returns the validated immutable commit OID pinned by the release policy gate
// (empty when PolicyEnabled() is false).
func (t ValidatedReleaseTarget) CommitOID() string { return t.commitOID }

// RemoteVerified reports whether origin remote alignment was verified against CommitOID().
func (t ValidatedReleaseTarget) RemoteVerified() bool { return t.remoteVerified }

// ResolveForgeTarget returns the target argument for forge release creation: when the policy
// gate ran and the caller supplied a non-empty target ref, it pins the target to the validated
// immutable CommitOID() (failing closed with an error if an enabled proof lacks a commit OID);
// when the policy gate is disabled, it preserves the trimmed caller target.
func (t ValidatedReleaseTarget) ResolveForgeTarget(callerTarget string) (string, error) {
	trimmed := strings.TrimSpace(callerTarget)
	if !t.policyEnabled {
		return trimmed, nil
	}
	if t.commitOID == "" {
		return "", errors.New("git release policy gate: missing validated commit OID on enabled proof")
	}
	if trimmed != "" {
		return t.commitOID, nil
	}
	return "", nil
}

func pinGitTagCreateTarget(args []string, callerRef, commitOID string) ([]string, error) {
	if commitOID == "" {
		return nil, errors.New("git release policy gate: missing validated commit OID for tag_create")
	}
	pinned := append([]string(nil), args...)
	if trimmedRef := strings.TrimSpace(callerRef); trimmedRef != "" {
		if len(pinned) == 0 || pinned[len(pinned)-1] != trimmedRef {
			return nil, fmt.Errorf("git release policy gate: unexpected tag_create argv suffix for ref %q", trimmedRef)
		}
		pinned[len(pinned)-1] = commitOID
		return pinned, nil
	}
	return append(pinned, commitOID), nil
}

type remoteRefResolverFunc func(ctx context.Context, refs ...string) (map[string]string, error)

var (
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
// `forge_workflow(action="create_release")`. Returns a typed immutable ValidatedReleaseTarget
// proof value (zero value with PolicyEnabled()==false when the policy is disabled).
func (m *Manager) evaluateGitReleasePolicy(ctx context.Context, repoRoot, resolvedDir, project, targetRef, tag string) (ValidatedReleaseTarget, error) {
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
	if baseCtx.Err() != nil {
		return nil, wrapErrCode(errcode.ExecFailed, "git ls-remote canceled", baseCtx.Err())
	}
	if timeout <= 0 {
		return nil, wrapErrCode(errcode.ExecTimeout, "git ls-remote origin timed out", context.DeadlineExceeded)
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
	procutil.ConfigureManagedProcessGroup(cmd)
	if startErr := cmd.Start(); startErr != nil {
		return nil, wrapErrCode(errcode.ExecFailed, "git ls-remote origin start failed", startErr)
	}
	waitErr, timedOut := procutil.WaitWithContext(lsCtx, cmd, nil, nil)
	if baseCtx.Err() != nil {
		return nil, wrapErrCode(errcode.ExecFailed, "git ls-remote canceled", baseCtx.Err())
	}
	if stdoutBuf.reachedLimit {
		return nil, errcode.Newf(errcode.UpstreamError, "git ls-remote origin output exceeded %d byte cap", maxReleaseLsRemoteBytes)
	}
	if timedOut {
		cause := lsCtx.Err()
		if cause == nil {
			cause = context.DeadlineExceeded
		}
		return nil, wrapErrCode(errcode.ExecTimeout, "git ls-remote origin timed out", cause)
	}
	if waitErr != nil {
		errBytes := bytes.TrimSpace(stderrBuf.buf.Bytes())
		if creds != nil && len(errBytes) > 0 {
			errBytes = creds.RedactSecrets(errBytes)
		}
		if len(errBytes) > 0 {
			return nil, wrapErrCode(errcode.UpstreamError, "git ls-remote origin failed", fmt.Errorf("git ls-remote origin failed: %s (%w)", string(errBytes), waitErr))
		}
		return nil, wrapErrCode(errcode.UpstreamError, "git ls-remote origin failed", fmt.Errorf("git ls-remote origin failed: %w", waitErr))
	}
	return parseGitLsRemoteOutput(stdoutBuf.buf.String()), nil
}

func evaluateGitReleasePolicyWithEnv(ctx context.Context, repoRoot, resolvedDir, project, targetRef, tag string, cmdEnv []string, policy GitCommitPolicy, lsRemoteFn remoteRefResolverFunc) (ValidatedReleaseTarget, error) {
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	if !eff.enabled {
		return ValidatedReleaseTarget{}, nil
	}

	//Why: Guard against nested-repository work_dir bypass where resolvedDir points to a
	// subdirectory with its own .git while repoRoot is the outer repository.
	if err := ensureSameGitTopLevel(ctx, repoRoot, resolvedDir, cmdEnv); err != nil {
		return ValidatedReleaseTarget{}, wrapErrCode(errcode.ExecFailed, "git release policy top-level check failed", fmt.Errorf("git release policy gate: %w", err))
	}

	displayRef, commitOID, err := resolveReleaseCommitOID(ctx, repoRoot, resolvedDir, cmdEnv, targetRef, tag)
	if err != nil {
		return ValidatedReleaseTarget{}, err
	}

	//Why: Even when all three document-specific flags are disabled via per-project override,
	// still resolve and pin the immutable commit OID and enforce remote alignment for
	// create_release so the control-plane release gate never fails open.
	if eff.blockReleaseWithDesignDocs || eff.requireBilingualParity || eff.checkBilingualLinks {
		treeFiles, treeOIDs, err := listGitTreeFiles(ctx, repoRoot, resolvedDir, cmdEnv, commitOID)
		if err != nil {
			return ValidatedReleaseTarget{}, wrapErrCode(errcode.ExecFailed, "git release policy tree inspection failed", fmt.Errorf("git release policy gate: inspect target tree %q (%s): %w", displayRef, commitOID, err))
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
				return ValidatedReleaseTarget{}, errcode.Newf(
					errcode.PolicyBlocked,
					"git release policy gate blocked release/tag for ref %q: retired design docs still present (%s); archive and remove docs/design/*.md during review/ closure before tagging or releasing",
					displayRef,
					strings.Join(leftover, ", "),
				)
			}
		}

		// 2. Full-tree bilingual documentation parity and top-of-file switcher link gate.
		if eff.requireBilingualParity || eff.checkBilingualLinks {
			if err := checkReleaseBilingualDocs(ctx, repoRoot, resolvedDir, cmdEnv, displayRef, commitOID, treeFiles, treeOIDs, eff); err != nil {
				return ValidatedReleaseTarget{}, err
			}
		}
	}

	//Why: Run remote alignment after fast local tree checks so dirty trees fail without
	// network round-trips, while forge create_release (tag != "") still fails closed if
	// origin is missing or remote refs diverge from the validated local commit OID.
	remoteVerified := false
	if strings.TrimSpace(tag) != "" {
		if err := verifyRemoteReleaseAlignment(ctx, repoRoot, resolvedDir, cmdEnv, targetRef, tag, commitOID, lsRemoteFn); err != nil {
			return ValidatedReleaseTarget{}, err
		}
		remoteVerified = true
	}
	return ValidatedReleaseTarget{
		policyEnabled:  true,
		commitOID:      commitOID,
		remoteVerified: remoteVerified,
	}, nil
}

// validateReleaseRefSyntax rejects revspec metacharacters (such as HEAD:docs subtree
// syntax, ranges, or parent/reflog modifiers) so release policy always resolves a whole
// commit tree rather than a subtree or ambiguous expression.
func validateReleaseRefSyntax(ref, label string) error {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\r\n\x00:~^@{") || strings.Contains(ref, "..") {
		return errcode.Newf(errcode.InvalidParams, "git release policy gate: invalid %s %q (must be a plain branch, tag, or commit SHA)", label, ref)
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
		return "", "", wrapErrCode(errcode.ExecFailed, "git release policy commit resolution failed", fmt.Errorf("git release policy gate: resolve commit for ref %q: %w", ref, err))
	}
	if !found {
		if trimmedTag != "" && strings.TrimSpace(targetRef) == "" {
			return "", "", errcode.Newf(
				errcode.PolicyBlocked,
				"git release policy gate blocked release for tag %q: local tag %q could not be resolved to a commit (create or fetch the tag locally, or specify an explicit target ref)",
				trimmedTag,
				ref,
			)
		}
		return "", "", errcode.Newf(errcode.InvalidParams, "git release policy gate: ref %q could not be resolved to a local commit", ref)
	}

	if trimmedTag != "" && strings.TrimSpace(targetRef) != "" {
		tagRef := "refs/tags/" + trimmedTag
		tagOID, tagFound, tagErr := resolveLocalCommitOIDStrict(ctx, repoRoot, resolvedDir, cmdEnv, tagRef)
		if tagErr != nil {
			return "", "", wrapErrCode(errcode.ExecFailed, "git release policy local tag check failed", fmt.Errorf("git release policy gate: check existing local tag %q: %w", tagRef, tagErr))
		}
		if tagFound && tagOID != oid {
			return "", "", errcode.Newf(
				errcode.PolicyBlocked,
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
			return false, wrapErrCode(errcode.ExecFailed, "git remote.origin.url check canceled", ctx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return false, nil
		}
		return false, wrapErrCode(errcode.ExecFailed, "git remote.origin.url check failed", fmt.Errorf("check remote.origin.url: %w", err))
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
			return "", nil, false, wrapErrCode(errcode.ExecFailed, "git release policy target classification canceled", ctx.Err())
		}
		return "", nil, false, wrapErrCode(errcode.ExecFailed, "git release policy target classification failed", fmt.Errorf("git release policy gate: classify target ref %q: %w", targetRef, err))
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
		return "", nil, false, errcode.Newf(
			errcode.PolicyBlocked,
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
		return wrapErrCode(errcode.ExecFailed, "git release policy origin check failed", fmt.Errorf("git release policy gate: %w", err))
	}
	//Why: create_release publishes to a remote forge via --repo <slug> even when the local
	// clone has no origin remote; skipping remote verification would fail open and allow
	// releasing against an already-existing dirty remote tag.
	if !hasOrigin {
		return errcode.Newf(
			errcode.PolicyBlocked,
			"git release policy gate blocked release for tag %q: origin remote is not configured, cannot verify remote tag/branch alignment before forge release",
			trimmedTag,
		)
	}
	if lsRemoteFn == nil {
		return errcode.New(errcode.PolicyBlocked, "git release policy gate: remote ref verifier unavailable for origin")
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
		return wrapErrCode(errcode.UpstreamError, "git release policy remote ref check failed", fmt.Errorf("git release policy gate: verify remote refs on origin before release: %w", err))
	}

	remoteTagOID := remoteRefs[peeledTagRef]
	if remoteTagOID == "" {
		remoteTagOID = remoteRefs[tagRef]
	}
	if remoteTagOID != "" {
		if remoteTagOID != localCommitOID {
			return errcode.Newf(
				errcode.PolicyBlocked,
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
		return errcode.Newf(
			errcode.PolicyBlocked,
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
		return errcode.Newf(
			errcode.PolicyBlocked,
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
		return errcode.Newf(
			errcode.PolicyBlocked,
			"git release policy gate blocked release for tag %q: remote target ref %q does not exist on origin; push the target ref before releasing",
			trimmedTag,
			remoteTargetRef,
		)
	}
	if remoteTargetOID != localCommitOID {
		return errcode.Newf(
			errcode.PolicyBlocked,
			"git release policy gate blocked release for tag %q: remote target ref %q on origin (%s) differs from local validated commit (%s); push or fetch before releasing",
			trimmedTag,
			remoteTargetRef,
			remoteTargetOID,
			localCommitOID,
		)
	}
	return nil
}

func listGitTreeFiles(ctx context.Context, repoRoot, _ string, _ []string, commitOID string) ([]string, map[string]string, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, wrapErrCode(errcode.ExecFailed, "git release policy tree inspection canceled", ctx.Err())
	}
	repo, err := openGoGitRepo(repoRoot)
	if err != nil {
		return nil, nil, wrapErrCode(errcode.ExecFailed, "git release policy repo open failed", fmt.Errorf("open git repo for tree %q: %w", commitOID, err))
	}
	commit, err := repo.CommitObject(plumbing.NewHash(commitOID))
	if err != nil {
		return nil, nil, wrapErrCode(errcode.ExecFailed, "git release policy commit load failed", fmt.Errorf("load commit %q: %w", commitOID, err))
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, nil, wrapErrCode(errcode.ExecFailed, "git release policy tree load failed", fmt.Errorf("load tree %q: %w", commitOID, err))
	}
	var files []string
	fileOIDs := make(map[string]string)
	iter := tree.Files()
	defer iter.Close()
	err = iter.ForEach(func(f *object.File) error {
		if ctx != nil && ctx.Err() != nil {
			return wrapErrCode(errcode.ExecFailed, "git release policy tree inspection canceled", ctx.Err())
		}
		//Why: Accept only regular file blobs (100644/100755) so symlinks (120000) and
		// gitlinks (160000) cannot satisfy release-tree bilingual or link checks.
		if !isRegularGoGitMode(f.Mode) {
			return nil
		}
		p := filepath.ToSlash(f.Name)
		files = append(files, p)
		if len(files) > maxReleaseTreeEntries {
			return errcode.Newf(errcode.PolicyBlocked, "git tree %q exceeded max entries (%d)", commitOID, maxReleaseTreeEntries)
		}
		fileOIDs[p] = f.Hash.String()
		return nil
	})
	if err != nil {
		return nil, nil, wrapErrCode(errcode.ExecFailed, "git release policy tree walk failed", err)
	}
	return files, fileOIDs, nil
}

// gitTreeDocSource reads regular-file blob prefixes directly in-process via go-git using
// the pre-enumerated O(1) regular-file OID map (zero git subprocess spawns per file).
type gitTreeDocSource struct {
	ctx      context.Context
	repo     *gogit.Repository
	treeOIDs map[string]string
}

func (s *gitTreeDocSource) Exists(relPath string) (bool, error) {
	if s.ctx != nil && s.ctx.Err() != nil {
		return false, s.ctx.Err()
	}
	_, ok := s.treeOIDs[relPath]
	return ok, nil
}

func (s *gitTreeDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	if s.ctx != nil && s.ctx.Err() != nil {
		return nil, false, s.ctx.Err()
	}
	oid, ok := s.treeOIDs[relPath]
	if !ok {
		return nil, false, nil
	}
	data, err := readGoGitBlobPrefix(s.repo, plumbing.NewHash(oid), maxBytes)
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
	if ctx != nil && ctx.Err() != nil {
		return wrapErrCode(errcode.ExecFailed, "git release policy bilingual check canceled", ctx.Err())
	}
	lowerTreeMap := make(map[string]string, len(treeFiles))
	var bilingualDocs []string
	for _, f := range treeFiles {
		if ctx != nil && ctx.Err() != nil {
			return wrapErrCode(errcode.ExecFailed, "git release policy bilingual check canceled", ctx.Err())
		}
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
			if ctx != nil && ctx.Err() != nil {
				return wrapErrCode(errcode.ExecFailed, "git release policy bilingual check canceled", ctx.Err())
			}
			if base, ok := bilingualRequiredBase(f); ok {
				if _, exists := lowerTreeMap[strings.ToLower(base)]; !exists {
					missing = append(missing, fmt.Sprintf("%s (missing paired base %s)", f, base))
				}
			}
		}
		if len(missing) > 0 {
			return errcode.Newf(errcode.PolicyBlocked, "git release policy gate blocked release/tag for ref %q: orphan bilingual documentation found: %s", displayRef, strings.Join(missing, "; "))
		}
	}

	if eff.checkBilingualLinks {
		if len(bilingualDocs) > maxReleaseBilingualDocs {
			return errcode.Newf(errcode.PolicyBlocked, "git release policy gate blocked release/tag for ref %q: bilingual markdown document count (%d) exceeds cap (%d)", displayRef, len(bilingualDocs), maxReleaseBilingualDocs)
		}
		repo, err := openGoGitRepo(repoRoot)
		if err != nil {
			return wrapErrCode(errcode.ExecFailed, "git release policy repo open failed", fmt.Errorf("git release policy gate: open repo for ref %q: %w", displayRef, err))
		}
		treeSrc := &gitTreeDocSource{
			ctx:      ctx,
			repo:     repo,
			treeOIDs: treeOIDs,
		}
		var broken []string
		var missingSwitchers []string
		for _, f := range bilingualDocs {
			if ctx != nil && ctx.Err() != nil {
				return wrapErrCode(errcode.ExecFailed, "git release policy bilingual check canceled", ctx.Err())
			}
			validTargets, badLinks, err := inspectTopRelativeMarkdownLinks(treeSrc, f)
			if err != nil {
				return wrapErrCode(errcode.ExecFailed, "git release policy link inspection failed", fmt.Errorf("git release policy gate: check links in %q: %w", f, err))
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
			return errcode.Newf(errcode.PolicyBlocked, "git release policy gate blocked release/tag for ref %q: broken top-of-file relative markdown links: %s", displayRef, strings.Join(broken, "; "))
		}
		if len(missingSwitchers) > 0 {
			return errcode.Newf(errcode.PolicyBlocked, "git release policy gate blocked release/tag for ref %q: paired bilingual docs missing top-of-file language switcher: %s", displayRef, strings.Join(missingSwitchers, "; "))
		}
	}
	return nil
}

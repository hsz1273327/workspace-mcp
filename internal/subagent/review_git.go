package subagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func (e *Engine) reviewMaxDiffBytes() int {
	if e == nil || e.cfg.ReviewMaxDiffBytes <= 0 {
		return config.DefaultReviewMaxDiffBytes
	}
	if e.cfg.ReviewMaxDiffBytes > config.MaxReviewMaxDiffBytes {
		return config.MaxReviewMaxDiffBytes
	}
	return e.cfg.ReviewMaxDiffBytes
}

const defaultReviewGitMaxOutputBytes = 4 * 1024 * 1024

func (e *Engine) maxReviewGitOutputBytes() int {
	if e != nil && e.reviewGitMaxOutputBytes > 0 {
		return e.reviewGitMaxOutputBytes
	}
	return defaultReviewGitMaxOutputBytes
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

// Why: Sharded review file discovery must fail closed on output truncation rather
// than silently dropping files from the shard inventory.
func (e *Engine) runGitDiffRangeStrict(ctx context.Context, workDir string, gitHelper GitCommandHelper, rangeSpec string, extraFlags, paths []string) (string, error) {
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
	out, truncated, err := e.runGitOutput(ctx, workDir, gitHelper, buildArgs(rangeSpec)...)
	if err != nil {
		// Fallback to two-dot diff when there is no common merge-base (e.g. shallow clone).
		out, truncated, err = e.runGitOutput(ctx, workDir, gitHelper, buildArgs(strings.Replace(rangeSpec, "...", "..", 1))...)
	}
	if err != nil {
		return "", err
	}
	if truncated {
		return "", fmt.Errorf("git diff %s output exceeded %d byte limit", rangeSpec, e.maxReviewGitOutputBytes())
	}
	return out, nil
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
		showArgs := []string{"show", "--stat", "--oneline", "-n", "1", "HEAD"}
		if len(paths) > 0 {
			showArgs = append(showArgs, "--")
			showArgs = append(showArgs, paths...)
		}
		if showOut, err := e.runGit(ctx, workDir, gitHelper, showArgs...); err == nil && strings.TrimSpace(showOut) != "" {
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
	diffPatch, _, err := e.collectDiffPatch(ctx, workDir, gitHelper, resolvedBase, resolvedHead, isolated, paths, maxBytes)
	if err != nil {
		return fmt.Sprintf("(diff patch unavailable: %v; inspect changed files with read/grep)", err)
	}
	return diffPatch
}

func (e *Engine) collectDiffPatch(ctx context.Context, workDir string, gitHelper GitCommandHelper, resolvedBase, resolvedHead string, isolated bool, paths []string, maxBytes int) (string, bool, error) {
	if maxBytes <= 0 {
		return "", false, nil
	}
	var sections []string

	if resolvedBase != "" {
		rangeSpec := resolvedBase + "..." + resolvedHead
		if !isolated {
			rangeSpec = resolvedBase + "...HEAD"
		}
		out, err := e.runGitDiffRange(ctx, workDir, gitHelper, rangeSpec, []string{"--no-color", "--unified=3", "-M", "-C"}, paths)
		if err != nil {
			return "", false, fmt.Errorf("compute git diff patch: %w", err)
		}
		if s := strings.TrimSpace(out); s != "" {
			sections = append(sections, s)
		}
	}

	if !isolated {
		diffArgs := []string{"diff", "--no-color", "--unified=3", "-M", "-C", "HEAD"}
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
		showArgs := []string{"show", "--no-color", "--format=", "--unified=3", "-M", "-C", "-n", "1", "HEAD"}
		if len(paths) > 0 {
			showArgs = append(showArgs, "--")
			showArgs = append(showArgs, paths...)
		}
		if showOut, err := e.runGit(ctx, workDir, gitHelper, showArgs...); err == nil && strings.TrimSpace(showOut) != "" {
			sections = append(sections, strings.TrimSpace(showOut))
		}
	}

	combined := strings.ToValidUTF8(strings.Join(sections, "\n\n"), "\uFFFD")
	truncated := false
	if len(combined) > maxBytes {
		truncated = true
		marker := "\n... [diff truncated at " + strconv.Itoa(maxBytes) + " bytes; inspect remaining changed files with read/grep]"
		if budget := maxBytes - len(marker); budget > 0 {
			combined = truncateUTF8Bytes(combined, budget) + marker
		} else {
			combined = truncateUTF8Bytes(combined, maxBytes)
		}
	}
	return combined, truncated, nil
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
	//Why: Translate origin/<branch> and refs/remotes/origin/<branch> into an explicit
	// remote-tracking refspec because git fetch origin origin/<branch> fails against
	// remotes that only expose refs/heads/<branch>, which would otherwise silently
	// fall back to a stale local remote-tracking ref.
	if strings.HasPrefix(ref, "origin/") {
		if branch := strings.TrimPrefix(ref, "origin/"); branch != "" {
			return "+refs/heads/" + branch + ":refs/remotes/origin/" + branch
		}
	}
	if strings.HasPrefix(ref, "refs/remotes/origin/") {
		if branch := strings.TrimPrefix(ref, "refs/remotes/origin/"); branch != "" {
			return "+refs/heads/" + branch + ":refs/remotes/origin/" + branch
		}
	}
	if strings.HasPrefix(ref, "refs/") || isHexSHA(ref) {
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
	out, _, err := e.runGitOutput(ctx, dir, gitHelper, args...)
	return out, err
}

// Why: File-inventory commands (e.g. ls-files -z, diff --name-only -z) feed shard
// planning directly; silently truncating mid-list would yield an incomplete review.
func (e *Engine) runGitStrict(ctx context.Context, dir string, gitHelper GitCommandHelper, args ...string) (string, error) {
	out, truncated, err := e.runGitOutput(ctx, dir, gitHelper, args...)
	if err != nil {
		return "", err
	}
	if truncated {
		return "", fmt.Errorf("git %s output exceeded %d byte limit", strings.Join(args, " "), e.maxReviewGitOutputBytes())
	}
	return out, nil
}

func (e *Engine) runGitOutput(ctx context.Context, dir string, gitHelper GitCommandHelper, args ...string) (string, bool, error) {
	if err := security.ValidateRepoGitConfig(dir); err != nil {
		return "", false, err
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
					return "", false, err
				}
			}
		}
	}
	baseEnv := security.StripAmbientGitRepoEnv(e.output.FilterEnv(os.Environ()))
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

	cmd := exec.Command("git", withSafe...)
	cmd.Dir = dir
	//Why: Prevent interactive credential prompts and isolate git + remote-helper children
	// in their own process group with bounded WaitDelay so timeouts never hang on open pipes.
	cmd.Env = security.MergeEnvPairs(cmdEnv, []string{"GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat"})

	outBuf := &reviewBoundedBuffer{limit: e.maxReviewGitOutputBytes()}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	err := procutil.RunWithContext(ctx, cmd)

	clean := outBuf.buf.Bytes()
	if gitHelper != nil {
		clean = gitHelper.RedactControlSecrets(clean)
	}
	clean = e.RedactSecrets(clean)
	if err != nil {
		return "", outBuf.truncated, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(clean)))
	}
	return string(clean), outBuf.truncated, nil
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

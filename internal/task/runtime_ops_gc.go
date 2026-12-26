package task

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	GCScopeIdleDevContainers     = "idle_devcontainers"
	GCScopeOrphanReviewWorktrees = "orphan_review_worktrees"
	GCScopeExpiredLogs           = "expired_logs"
	GCScopeDockerDangling        = "docker_dangling"
)

var validGCScopes = map[string]struct{}{
	GCScopeIdleDevContainers:     {},
	GCScopeOrphanReviewWorktrees: {},
	GCScopeExpiredLogs:           {},
	GCScopeDockerDangling:        {},
}

var defaultGCScopes = []string{
	GCScopeIdleDevContainers,
	GCScopeOrphanReviewWorktrees,
	GCScopeExpiredLogs,
}

// RunRuntimeGC previews (dryRun=true) or executes (dryRun=false) whitelisted safe garbage collection.
func (m *Manager) RunRuntimeGC(ctx context.Context, scopes []string, dryRun bool, idleTTL time.Duration) (*RuntimeGCResult, error) {
	effScopes, err := normalizeGCScopes(scopes)
	if err != nil {
		return nil, err
	}

	activeLogPaths := m.activeLogPaths()

	res := &RuntimeGCResult{
		DryRun: dryRun,
		Scopes: effScopes,
		Items:  make([]GCItemSummary, 0),
	}

	for _, scope := range effScopes {
		switch scope {
		case GCScopeOrphanReviewWorktrees:
			m.gcOrphanReviewWorktrees(ctx, scope, dryRun, res)
		case GCScopeExpiredLogs:
			m.gcExpiredLogs(scope, dryRun, activeLogPaths, res)
		case GCScopeIdleDevContainers:
			m.gcIdleDevContainers(ctx, scope, dryRun, idleTTL, res)
		case GCScopeDockerDangling:
			m.gcDockerDangling(ctx, scope, dryRun, res)
		}
	}

	return res, nil
}

func (m *Manager) gcOrphanReviewWorktrees(ctx context.Context, scope string, dryRun bool, res *RuntimeGCResult) {
	orphans, skippedActive := m.findOrphanReviewWorktrees()
	res.SkippedActiveLocked += skippedActive
	for _, fullPath := range orphans {
		size := dirSizeBytes(fullPath)
		res.EstimatedReclaimB += size
		name := filepath.Base(fullPath)
		if dryRun {
			res.Items = append(res.Items, GCItemSummary{
				Scope:          scope,
				Target:         name,
				EstimatedBytes: size,
				Action:         "would_remove",
			})
			continue
		}
		if rmErr := m.removeOrphanReviewWorktree(ctx, fullPath); rmErr != nil {
			var pruneWarn *worktreePruneWarningError
			if errors.As(rmErr, &pruneWarn) {
				//Why: The directory was already deleted from disk, so record reclaimed bytes
				// and surface the prune warning in Detail instead of misreporting a deletion error.
				res.ReclaimedBytes += size
				res.Items = append(res.Items, GCItemSummary{
					Scope:          scope,
					Target:         name,
					EstimatedBytes: size,
					Action:         "removed",
					Detail:         pruneWarn.Error(),
				})
			} else {
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: name,
					Action: "error",
					Detail: rmErr.Error(),
				})
			}
		} else {
			res.ReclaimedBytes += size
			res.Items = append(res.Items, GCItemSummary{
				Scope:          scope,
				Target:         name,
				EstimatedBytes: size,
				Action:         "removed",
			})
		}
	}
}

func (m *Manager) gcExpiredLogs(scope string, dryRun bool, activeLogPaths map[string]struct{}, res *RuntimeGCResult) {
	logDir := ""
	if m.output != nil {
		logDir = m.output.LogDir()
	}
	retention := m.limits.TaskLogRetention
	if retention <= 0 {
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "expired_task_logs",
			Action: "skipped",
			Detail: "task_log_retention is disabled (<= 0s)",
		})
		return
	}
	if logDir == "" {
		return
	}
	cutoff := time.Now().Add(-retention)
	entries, readErr := os.ReadDir(logDir)
	if readErr != nil {
		return
	}
	var removedPaths map[string]struct{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		full := filepath.Join(logDir, entry.Name())
		if _, active := activeLogPaths[filepath.Clean(full)]; active {
			res.SkippedActiveLocked++
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil || info.ModTime().After(cutoff) {
			continue
		}
		size := info.Size()
		res.EstimatedReclaimB += size
		if dryRun {
			res.Items = append(res.Items, GCItemSummary{
				Scope:          scope,
				Target:         entry.Name(),
				EstimatedBytes: size,
				Action:         "would_remove",
			})
			continue
		}
		if rmErr := security.RemoveTaskLogNoFollow(full); rmErr != nil {
			res.Items = append(res.Items, GCItemSummary{
				Scope:  scope,
				Target: entry.Name(),
				Action: "error",
				Detail: rmErr.Error(),
			})
		} else {
			if removedPaths == nil {
				removedPaths = make(map[string]struct{})
			}
			removedPaths[full] = struct{}{}
			res.ReclaimedBytes += size
			res.Items = append(res.Items, GCItemSummary{
				Scope:          scope,
				Target:         entry.Name(),
				EstimatedBytes: size,
				Action:         "removed",
			})
		}
	}
	if len(removedPaths) > 0 {
		m.mu.Lock()
		m.pruneSpilledLogsByPathLocked(removedPaths, time.Time{})
		m.mu.Unlock()
	}
}

func (m *Manager) gcIdleDevContainers(ctx context.Context, scope string, dryRun bool, idleTTL time.Duration, res *RuntimeGCResult) {
	if idleTTL <= 0 {
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "idle_managed_devcontainers",
			Action: "skipped",
			Detail: "devcontainer_idle_ttl is disabled (<= 0s)",
		})
		return
	}
	m.mu.Lock()
	activeCount := len(m.activeLifecycle)
	m.mu.Unlock()
	if activeCount > 0 {
		res.SkippedActiveLocked += activeCount
	}
	if dryRun {
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "idle_managed_devcontainers",
			Action: "would_remove",
			Detail: fmt.Sprintf("would reap idle managed DevContainers (active lifecycle locks skipped: %d)", activeCount),
		})
		return
	}
	if m.router != nil {
		reaped := m.router.ReclaimIdleDevContainers(ctx, idleTTL, m.ActiveRepoRoots())
		action := "removed"
		if len(reaped) == 0 {
			//Why: Report "noop" rather than "removed" when zero idle containers were reaped so
			// runtime_ops(action="gc") diagnostics accurately reflect whether anything changed.
			action = "noop"
		}
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "idle_managed_devcontainers",
			Action: action,
			Detail: fmt.Sprintf("reaped %d idle managed DevContainer(s)", len(reaped)),
		})
	}
}

func (m *Manager) gcDockerDangling(ctx context.Context, scope string, dryRun bool, res *RuntimeGCResult) {
	if busy, reason := m.hasActiveDockerWorkload(); busy {
		res.SkippedActiveLocked++
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "docker_dangling_images_and_build_cache",
			Action: "skipped",
			Detail: reason,
		})
		return
	}
	if dryRun {
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "docker_dangling_images_and_build_cache",
			Action: "would_remove",
			Detail: "would run whitelisted `docker image prune -f` and `docker builder prune -f`",
		})
		return
	}
	if _, lookErr := exec.LookPath("docker"); lookErr != nil {
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "docker_dangling_images_and_build_cache",
			Action: "skipped",
			Detail: "docker CLI unavailable",
		})
		return
	}
	//Why: Give each Docker prune command its own timeout and bounded output buffer so
	// a slow image prune cannot starve builder prune and huge ID lists cannot bloat memory.
	const maxGCPruneOutputBytes = 64 * 1024
	dockerEnv := filteredDockerEnv(m.output)
	imgOut, imgErr := runBoundedDockerPruneWithEnv(ctx, 30*time.Second, maxGCPruneOutputBytes, dockerEnv, "image", "prune", "-f")
	bldOut, bldErr := runBoundedDockerPruneWithEnv(ctx, 30*time.Second, maxGCPruneOutputBytes, dockerEnv, "builder", "prune", "-f")
	if imgErr != nil || bldErr != nil {
		res.Items = append(res.Items, GCItemSummary{
			Scope:  scope,
			Target: "docker_dangling_images_and_build_cache",
			Action: "error",
			Detail: fmt.Sprintf("image_prune_err=%v builder_prune_err=%v", imgErr, bldErr),
		})
		return
	}
	res.Items = append(res.Items, GCItemSummary{
		Scope:  scope,
		Target: "docker_dangling_images_and_build_cache",
		Action: "removed",
		Detail: strings.TrimSpace(imgOut + " " + bldOut),
	})
}

type gcBoundedWriter struct {
	limit     int
	truncated bool
	buf       strings.Builder
}

func (w *gcBoundedWriter) Write(p []byte) (int, error) {
	rem := w.limit - w.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = w.buf.Write(p)
		} else {
			_, _ = w.buf.Write(p[:rem])
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil
}

var dockerPruneBinary = "docker"

func runBoundedDockerPrune(ctx context.Context, timeout time.Duration, maxBytes int, args ...string) (string, error) {
	return runBoundedDockerPruneWithEnv(ctx, timeout, maxBytes, filteredDockerEnv(nil), args...)
}

func runBoundedDockerPruneWithEnv(ctx context.Context, timeout time.Duration, maxBytes int, env []string, args ...string) (string, error) {
	pruneCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	//Why: Run docker prune via procutil.RunWithContext so timeout/cancellation tears
	// down the entire process group and bounds stdio pipe draining via WaitDelay,
	// preventing lingering Docker CLI plugins/children from hanging GC.
	cmd := exec.Command(dockerPruneBinary, args...)
	cmd.Env = env
	w := &gcBoundedWriter{limit: maxBytes}
	cmd.Stdout = w
	cmd.Stderr = w
	err := procutil.RunWithContext(pruneCtx, cmd)
	out := strings.TrimSpace(w.buf.String())
	if w.truncated {
		out += " ...[truncated]"
	}
	return out, err
}

func (m *Manager) hasActiveDockerWorkload() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := len(m.activeLifecycle); n > 0 {
		return true, fmt.Sprintf("skipped while %d DevContainer lifecycle lock(s) are active", n)
	}
	if n := len(m.activeSync); n > 0 {
		return true, fmt.Sprintf("skipped while %d synchronous workspace operation(s) are active", n)
	}
	if n := len(m.activeReviewWorktrees); n > 0 {
		return true, fmt.Sprintf("skipped while %d isolated review worktree(s) are active", n)
	}
	if n := len(m.activeScopedDispatch); n > 0 {
		return true, fmt.Sprintf("skipped while %d scoped subagent dispatch(es) are active", n)
	}
	runningBG := m.pendingBG
	for _, bt := range m.tasks {
		bt.mu.Lock()
		isRunning := bt.info.Status == BGStatusRunning
		bt.mu.Unlock()
		if isRunning {
			runningBG++
		}
	}
	if runningBG > 0 {
		return true, fmt.Sprintf("skipped while %d background task(s) are running", runningBG)
	}
	return false, ""
}

func normalizeGCScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return append([]string(nil), defaultGCScopes...), nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm == "" {
			continue
		}
		if _, ok := validGCScopes[norm]; !ok {
			return nil, fmt.Errorf("invalid gc scope %q (allowed: %s, %s, %s, %s)", s, GCScopeIdleDevContainers, GCScopeOrphanReviewWorktrees, GCScopeExpiredLogs, GCScopeDockerDangling)
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("scopes cannot be empty")
	}
	return out, nil
}

func canonicalWorktreeKey(dir string) string {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || clean == "." {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil && resolved != "" {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil && resolved != "" {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, filepath.Clean(resolved))
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

// RegisterActiveReviewWorktree marks an isolated review worktree directory as in-use so
// runtime_ops(gc) will never delete it while a review is running. Returns an idempotent release func.
func (m *Manager) RegisterActiveReviewWorktree(dir string) func() {
	if m == nil {
		return func() {}
	}
	clean := canonicalWorktreeKey(dir)
	if clean == "" {
		return func() {}
	}
	m.mu.Lock()
	if m.activeReviewWorktrees == nil {
		m.activeReviewWorktrees = make(map[string]int)
	}
	m.activeReviewWorktrees[clean]++
	m.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			if m.activeReviewWorktrees[clean] > 1 {
				m.activeReviewWorktrees[clean]--
			} else {
				delete(m.activeReviewWorktrees, clean)
			}
			m.mu.Unlock()
		})
	}
}

func (m *Manager) isReviewWorktreeActive(dir string) bool {
	if m == nil {
		return false
	}
	clean := canonicalWorktreeKey(dir)
	if clean == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeReviewWorktrees[clean] > 0
}

// openSafeReviewWorktreeBase pins workspaceRoot via OpenSafeOSRoot and opens the
// .workspace-mcp-review directory only if it is a real (non-symlink) directory
// strictly contained inside workspaceRoot.
func openSafeReviewWorktreeBase(workspaceRoot string) (*os.Root, string, error) {
	wsRoot, err := security.OpenSafeOSRoot(workspaceRoot)
	if err != nil {
		return nil, "", fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = wsRoot.Close() }()

	dirName := security.ReviewWorktreeDirName
	info, err := wsRoot.Lstat(dirName)
	if err != nil {
		return nil, "", err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("refusing to traverse symlinked review worktree base %q", dirName)
	}
	if !info.IsDir() {
		return nil, "", fmt.Errorf("review worktree base %q is not a directory", dirName)
	}
	reviewRoot, err := wsRoot.OpenRoot(dirName)
	if err != nil {
		return nil, "", err
	}
	openedInfo, statErr := reviewRoot.Stat(".")
	if statErr != nil || !os.SameFile(info, openedInfo) {
		_ = reviewRoot.Close()
		return nil, "", fmt.Errorf("review worktree base %q changed concurrently (possible symlink swap)", dirName)
	}
	reviewBase := filepath.Join(workspaceRoot, dirName)
	realBase, err1 := filepath.EvalSymlinks(workspaceRoot)
	realReviewBase, err2 := filepath.EvalSymlinks(reviewBase)
	if err1 != nil || err2 != nil || filepath.Clean(realReviewBase) != filepath.Join(filepath.Clean(realBase), dirName) {
		_ = reviewRoot.Close()
		return nil, "", fmt.Errorf("review worktree base %q resolves outside workspace root", dirName)
	}
	return reviewRoot, reviewBase, nil
}

// findOrphanReviewWorktrees lists review worktree directories that are not
// currently registered in activeReviewWorktrees (PrepareReview registers each
// worktree via RegisterActiveReviewWorktree before running git worktree add).
func (m *Manager) findOrphanReviewWorktrees() ([]string, int) {
	if m.guard == nil {
		return nil, 0
	}
	reviewRoot, reviewBase, err := openSafeReviewWorktreeBase(m.guard.Root())
	if err != nil {
		return nil, 0
	}
	defer func() { _ = reviewRoot.Close() }()
	dirFile, err := reviewRoot.Open(".")
	if err != nil {
		return nil, 0
	}
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil, 0
	}
	var orphans []string
	skippedActive := 0
	for _, entry := range entries {
		if entry.Type()&fs.ModeSymlink != 0 || !entry.IsDir() {
			continue
		}
		name := entry.Name()
		//Why: Per-project review worktrees live under .workspace-mcp-review/<ws_project_key>/rev-...;
		// descend into ws_* bucket directories rather than treating the bucket itself as an orphan worktree,
		// while still handling legacy flat .workspace-mcp-review/rev-... directories.
		if strings.HasPrefix(name, "ws_") {
			subFile, subErr := reviewRoot.Open(name)
			if subErr != nil {
				continue
			}
			subEntries, rdErr := subFile.ReadDir(-1)
			_ = subFile.Close()
			if rdErr != nil {
				continue
			}
			for _, sub := range subEntries {
				if sub.Type()&fs.ModeSymlink != 0 || !sub.IsDir() {
					continue
				}
				fullPath := filepath.Join(reviewBase, name, sub.Name())
				if m.isReviewWorktreeActive(fullPath) {
					skippedActive++
					continue
				}
				orphans = append(orphans, fullPath)
			}
			continue
		}
		fullPath := filepath.Join(reviewBase, name)
		if m.isReviewWorktreeActive(fullPath) {
			skippedActive++
			continue
		}
		orphans = append(orphans, fullPath)
	}
	sort.Strings(orphans)
	return orphans, skippedActive
}

// resolveMainRepoFromWorktree parses a worktree's .git file ("gitdir: ...") and
// returns the owning main repository root if it resides inside m.guard.Root().
func (m *Manager) resolveMainRepoFromWorktree(wtDir string) string {
	if m.guard == nil {
		return ""
	}
	raw, err := security.ReadRegularFileBounded(filepath.Join(wtDir, ".git"), 4096)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "gitdir:") {
		return ""
	}
	gitDir := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if gitDir == "" {
		return ""
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(wtDir, gitDir)
	}
	gitDir = filepath.Clean(gitDir)
	if filepath.Base(filepath.Dir(gitDir)) != "worktrees" {
		return ""
	}
	dotGit := filepath.Dir(filepath.Dir(gitDir))
	if filepath.Base(dotGit) != ".git" {
		return ""
	}
	mainRepo := filepath.Dir(dotGit)
	root := filepath.Clean(m.guard.Root())
	if rel, err := filepath.Rel(root, mainRepo); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return mainRepo
}

func (m *Manager) removeOrphanReviewWorktree(ctx context.Context, fullPath string) error {
	if m.guard == nil {
		return errors.New("workspace guard is not configured")
	}
	//Why: Pin .workspace-mcp-review via OpenSafeOSRoot and verify the target is a direct,
	// non-symlink child directory strictly inside reviewBase before running git worktree remove
	// or recursive deletion, preventing GC from deleting symlink-target directories outside workspace.
	reviewRoot, reviewBase, err := openSafeReviewWorktreeBase(m.guard.Root())
	if err != nil {
		return err
	}
	defer func() { _ = reviewRoot.Close() }()
	rel, relErr := filepath.Rel(filepath.Clean(reviewBase), filepath.Clean(fullPath))
	if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("refusing to remove review worktree path %q outside %q", fullPath, reviewBase)
	}
	relParts := strings.Split(filepath.ToSlash(rel), "/")
	deleteRoot := reviewRoot
	deleteName := relParts[0]
	switch len(relParts) {
	case 1:
		//Why: Never allow a single-segment call targeting a per-project ws_* bucket
		// (which would delete every active and orphan worktree inside that project);
		// legacy flat worktrees always carry the rev- prefix.
		if !strings.HasPrefix(relParts[0], "rev-") {
			return fmt.Errorf("refusing to remove non-worktree entry %q inside %q", relParts[0], reviewBase)
		}
	case 2:
		// Per-project layout: .workspace-mcp-review/ws_<key>/rev-*
		if !strings.HasPrefix(relParts[0], "ws_") || !strings.HasPrefix(relParts[1], "rev-") || relParts[1] == "." || relParts[1] == ".." {
			return fmt.Errorf("refusing to remove review worktree path %q outside %q", fullPath, reviewBase)
		}
		bucketInfo, bErr := reviewRoot.Lstat(relParts[0])
		if bErr != nil || bucketInfo.Mode()&fs.ModeSymlink != 0 || !bucketInfo.IsDir() {
			return fmt.Errorf("refusing to traverse non-directory or symlink project bucket %q", relParts[0])
		}
		//Why: Pin the per-project bucket via reviewRoot.OpenRoot and verify SameFile so
		// RemoveAll executes through the pinned bucket fd instead of traversing relParts[0]
		// by path (closing the symlink-swap TOCTOU window).
		bucketRoot, openErr := reviewRoot.OpenRoot(relParts[0])
		if openErr != nil {
			return fmt.Errorf("open project review bucket %q: %w", relParts[0], openErr)
		}
		defer func() { _ = bucketRoot.Close() }()
		if openedInfo, statErr := bucketRoot.Stat("."); statErr != nil || !os.SameFile(bucketInfo, openedInfo) {
			return fmt.Errorf("project review bucket %q changed concurrently (possible symlink swap)", relParts[0])
		}
		deleteRoot = bucketRoot
		deleteName = relParts[1]
	default:
		return fmt.Errorf("refusing to remove review worktree path %q outside %q", fullPath, reviewBase)
	}
	info, lerr := deleteRoot.Lstat(deleteName)
	if lerr != nil {
		if errors.Is(lerr, fs.ErrNotExist) {
			return nil
		}
		return lerr
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("refusing to remove non-directory or symlink review worktree %q", rel)
	}
	if realBase, err1 := filepath.EvalSymlinks(reviewBase); err1 != nil {
		return err1
	} else if realTarget, err2 := filepath.EvalSymlinks(fullPath); err2 != nil || filepath.Clean(realTarget) != filepath.Join(filepath.Clean(realBase), rel) {
		return fmt.Errorf("refusing to remove review worktree %q resolving outside review base", rel)
	}
	mainRepo := m.resolveMainRepoFromWorktree(fullPath)
	canRunGit := mainRepo != "" && security.ValidateRepoGitConfig(mainRepo) == nil
	//Why: Delete strictly through the fd-pinned deleteRoot handle rather than passing
	// a mutable path string to `git worktree remove`, closing the symlink-swap TOCTOU window,
	// then prune stale worktree metadata from the main repository.
	if rmErr := deleteRoot.RemoveAll(deleteName); rmErr != nil {
		return rmErr
	}
	if canRunGit {
		pruneCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		pruneArgs := append([]string{}, security.SafeGitArgs(false)...)
		pruneArgs = append(pruneArgs, "-c", "safe.directory="+mainRepo, "-C", mainRepo, "worktree", "prune")
		cmd := exec.CommandContext(pruneCtx, "git", pruneArgs...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if pruneErr := cmd.Run(); pruneErr != nil {
			return &worktreePruneWarningError{rel: rel, err: pruneErr}
		}
	}
	return nil
}

type worktreePruneWarningError struct {
	rel string
	err error
}

func (e *worktreePruneWarningError) Error() string {
	return fmt.Sprintf("removed review worktree %q but git worktree prune failed: %v", e.rel, e.err)
}

func (e *worktreePruneWarningError) Unwrap() error {
	return e.err
}

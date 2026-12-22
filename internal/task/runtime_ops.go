package task

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strconv"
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

// CgroupStats reports container cgroup v2 or v1 resource watermarks.
type CgroupStats struct {
	Version          string  `json:"version"` // "v2", "v1", or "unavailable"
	PidsCurrent      int64   `json:"pids_current,omitempty"`
	PidsMax          string  `json:"pids_max,omitempty"`
	CPUQuotaCores    float64 `json:"cpu_quota_cores,omitempty"`
	MemoryUsageBytes int64   `json:"memory_usage_bytes,omitempty"`
	MemoryMaxBytes   int64   `json:"memory_max_bytes,omitempty"`
}

// GoRuntimeStats reports control-plane Go runtime metrics.
type GoRuntimeStats struct {
	Goroutines    int    `json:"goroutines"`
	GOMAXPROCS    int    `json:"gomaxprocs"`
	MemAllocBytes uint64 `json:"mem_alloc_bytes"`
	MemSysBytes   uint64 `json:"mem_sys_bytes"`
}

// ZombieStats reports zombie process count when /proc is readable.
type ZombieStats struct {
	Available bool `json:"available"`
	Count     int  `json:"count"`
}

// StorageDiagnostics summarizes control-plane log and review worktree disk usage.
type StorageDiagnostics struct {
	TaskLogDir            string `json:"task_log_dir,omitempty"`
	TaskLogFiles          int    `json:"task_log_files"`
	TaskLogBytes          int64  `json:"task_log_bytes"`
	OrphanReviewWorktrees int    `json:"orphan_review_worktrees"`
}

// SidecarHealth summarizes configured sidecar connectivity without exposing credentials.
type SidecarHealth struct {
	Docker        string `json:"docker"`
	ValkeyPreview string `json:"valkey_preview"`
	RcloneSync    string `json:"rclone_sync"`
}

// RuntimeDiagnostics is returned by runtime_ops(action="diagnostics").
type RuntimeDiagnostics struct {
	Timestamp            string             `json:"timestamp"`
	Cgroup               CgroupStats        `json:"cgroup"`
	GoRuntime            GoRuntimeStats     `json:"go_runtime"`
	Zombies              ZombieStats        `json:"zombies"`
	RunningBGTasks       int                `json:"running_bg_tasks"`
	TrackedBGTasks       int                `json:"tracked_bg_tasks"`
	ActiveLifecycleRepos int                `json:"active_lifecycle_repos"`
	Storage              StorageDiagnostics `json:"storage"`
	Sidecars             SidecarHealth      `json:"sidecars"`
}

// DiagnosticsOptions provides optional probes for sidecar health.
type DiagnosticsOptions struct {
	CgroupRoot     string // defaults to "/sys/fs/cgroup"
	ProcRoot       string // defaults to "/proc"
	CheckPreview   func(context.Context) error
	HasRcloneSync  bool
	SkipDockerInfo bool
}

// GCItemSummary describes a single reclaimable or reclaimed item.
type GCItemSummary struct {
	Scope          string `json:"scope"`
	Target         string `json:"target"`
	EstimatedBytes int64  `json:"estimated_bytes"`
	Action         string `json:"action"` // "would_remove", "removed", "skipped", "error"
	Detail         string `json:"detail,omitempty"`
}

// RuntimeGCResult is returned by runtime_ops(action="gc").
type RuntimeGCResult struct {
	DryRun              bool            `json:"dry_run"`
	Scopes              []string        `json:"scopes"`
	Items               []GCItemSummary `json:"items"`
	ReclaimedBytes      int64           `json:"reclaimed_bytes"`
	EstimatedReclaimB   int64           `json:"estimated_reclaim_bytes"`
	SkippedActiveLocked int             `json:"skipped_active_locked"`
}

// CollectRuntimeDiagnostics gathers read-only control-plane, cgroup, storage, and sidecar diagnostics.
func (m *Manager) CollectRuntimeDiagnostics(ctx context.Context, opts DiagnosticsOptions) *RuntimeDiagnostics {
	cgroupRoot := strings.TrimSpace(opts.CgroupRoot)
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	procRoot := strings.TrimSpace(opts.ProcRoot)
	if procRoot == "" {
		procRoot = "/proc"
	}

	var ms goruntime.MemStats
	goruntime.ReadMemStats(&ms)

	allTasks := m.ListBG()
	runningCount := 0
	for _, t := range allTasks {
		if t.Status == BGStatusRunning {
			runningCount++
		}
	}

	m.mu.Lock()
	activeLifecycleCount := len(m.activeLifecycle)
	m.mu.Unlock()

	logDir := ""
	if m.output != nil {
		logDir = m.output.LogDir()
	}
	logFiles, logBytes := scanDirStats(logDir)
	orphanList, _ := m.findOrphanReviewWorktrees()
	orphanWorktrees := len(orphanList)

	dockerStatus := "unavailable"
	if !opts.SkipDockerInfo {
		dockerStatus = probeDockerHealth(ctx)
	}
	previewStatus := "not_configured"
	if opts.CheckPreview != nil {
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if err := opts.CheckPreview(pCtx); err == nil {
			previewStatus = "ok"
		} else {
			previewStatus = "error"
		}
		cancel()
	}
	rcloneStatus := "not_configured"
	if opts.HasRcloneSync {
		rcloneStatus = "configured"
	}

	return &RuntimeDiagnostics{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Cgroup:    ReadCgroupStats(cgroupRoot),
		GoRuntime: GoRuntimeStats{
			Goroutines:    goruntime.NumGoroutine(),
			GOMAXPROCS:    goruntime.GOMAXPROCS(0),
			MemAllocBytes: ms.Alloc,
			MemSysBytes:   ms.Sys,
		},
		Zombies:              CountZombieProcesses(procRoot),
		RunningBGTasks:       runningCount,
		TrackedBGTasks:       len(allTasks),
		ActiveLifecycleRepos: activeLifecycleCount,
		Storage: StorageDiagnostics{
			TaskLogDir:            logDir,
			TaskLogFiles:          logFiles,
			TaskLogBytes:          logBytes,
			OrphanReviewWorktrees: orphanWorktrees,
		},
		Sidecars: SidecarHealth{
			Docker:        dockerStatus,
			ValkeyPreview: previewStatus,
			RcloneSync:    rcloneStatus,
		},
	}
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
					res.Items = append(res.Items, GCItemSummary{
						Scope:  scope,
						Target: name,
						Action: "error",
						Detail: rmErr.Error(),
					})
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

		case GCScopeExpiredLogs:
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
				continue
			}
			cutoff := time.Now().Add(-retention)
			if logDir != "" {
				entries, readErr := os.ReadDir(logDir)
				if readErr == nil {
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
							res.ReclaimedBytes += size
							res.Items = append(res.Items, GCItemSummary{
								Scope:          scope,
								Target:         entry.Name(),
								EstimatedBytes: size,
								Action:         "removed",
							})
						}
					}
				}
			}

		case GCScopeIdleDevContainers:
			if idleTTL <= 0 {
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: "idle_managed_devcontainers",
					Action: "skipped",
					Detail: "devcontainer_idle_ttl is disabled (<= 0s)",
				})
				continue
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
			} else if m.router != nil {
				reaped := m.router.ReclaimIdleDevContainers(ctx, idleTTL, m.ActiveRepoRoots())
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: "idle_managed_devcontainers",
					Action: "removed",
					Detail: fmt.Sprintf("reaped %d idle managed DevContainer(s)", len(reaped)),
				})
			}

		case GCScopeDockerDangling:
			if busy, reason := m.hasActiveDockerWorkload(); busy {
				res.SkippedActiveLocked++
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: "docker_dangling_images_and_build_cache",
					Action: "skipped",
					Detail: reason,
				})
				continue
			}
			if dryRun {
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: "docker_dangling_images_and_build_cache",
					Action: "would_remove",
					Detail: "would run whitelisted `docker image prune -f` and `docker builder prune -f`",
				})
				continue
			}
			if _, lookErr := exec.LookPath("docker"); lookErr != nil {
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: "docker_dangling_images_and_build_cache",
					Action: "skipped",
					Detail: "docker CLI unavailable",
				})
				continue
			}
			//Why: Give each Docker prune command its own timeout and bounded output buffer so
			// a slow image prune cannot starve builder prune and huge ID lists cannot bloat memory.
			const maxGCPruneOutputBytes = 64 * 1024
			imgOut, imgErr := runBoundedDockerPrune(ctx, 30*time.Second, maxGCPruneOutputBytes, "image", "prune", "-f")
			bldOut, bldErr := runBoundedDockerPrune(ctx, 30*time.Second, maxGCPruneOutputBytes, "builder", "prune", "-f")
			if imgErr != nil || bldErr != nil {
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: "docker_dangling_images_and_build_cache",
					Action: "error",
					Detail: fmt.Sprintf("image_prune_err=%v builder_prune_err=%v", imgErr, bldErr),
				})
			} else {
				res.Items = append(res.Items, GCItemSummary{
					Scope:  scope,
					Target: "docker_dangling_images_and_build_cache",
					Action: "removed",
					Detail: strings.TrimSpace(imgOut + " " + bldOut),
				})
			}
		}
	}

	return res, nil
}

// insertTeaLoginFlag inserts "--login <loginName>" before the first "--" option terminator
// (or appends it at the end if no "--" is present) so positional operands after "--" stay protected.
func insertTeaLoginFlag(args []string, loginName string) []string {
	out := make([]string, 0, len(args)+2)
	for i, a := range args {
		if a == "--" {
			out = append(out, "--login", loginName)
			out = append(out, args[i:]...)
			return out
		}
		out = append(out, a)
	}
	return append(out, "--login", loginName)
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
	pruneCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	//Why: Run docker prune via procutil.RunWithContext so timeout/cancellation tears
	// down the entire process group and bounds stdio pipe draining via WaitDelay,
	// preventing lingering Docker CLI plugins/children from hanging GC.
	cmd := exec.Command(dockerPruneBinary, args...)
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
	if relErr != nil || rel == "." || rel == ".." || strings.ContainsAny(rel, "/\\") {
		return fmt.Errorf("refusing to remove review worktree path %q outside %q", fullPath, reviewBase)
	}
	info, lerr := reviewRoot.Lstat(rel)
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
	if canRunGit {
		rmCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		rmArgs := append([]string{}, security.SafeGitArgs(false)...)
		rmArgs = append(rmArgs, "-c", "safe.directory="+mainRepo, "-C", mainRepo, "worktree", "remove", "--force", fullPath)
		cmd := exec.CommandContext(rmCtx, "git", rmArgs...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if err := cmd.Run(); err == nil {
			if _, statErr := reviewRoot.Lstat(rel); errors.Is(statErr, fs.ErrNotExist) {
				return nil
			}
		}
	}
	if rmErr := reviewRoot.RemoveAll(rel); rmErr != nil {
		return rmErr
	}
	if canRunGit {
		pruneCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		pruneArgs := append([]string{}, security.SafeGitArgs(false)...)
		pruneArgs = append(pruneArgs, "-c", "safe.directory="+mainRepo, "-C", mainRepo, "worktree", "prune")
		cmd := exec.CommandContext(pruneCtx, "git", pruneArgs...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		_ = cmd.Run()
	}
	return nil
}

// ReadCgroupStats parses Linux cgroup v2 or v1 resource watermarks under cgroupRoot.
func ReadCgroupStats(cgroupRoot string) CgroupStats {
	// Try cgroup v2 unified hierarchy first.
	if _, err := os.Stat(filepath.Join(cgroupRoot, "cgroup.controllers")); err == nil {
		st := CgroupStats{Version: "v2"}
		if v, ok := readInt64File(filepath.Join(cgroupRoot, "pids.current")); ok {
			st.PidsCurrent = v
		}
		if raw, ok := readTrimmedFile(filepath.Join(cgroupRoot, "pids.max")); ok {
			st.PidsMax = raw
		}
		if raw, ok := readTrimmedFile(filepath.Join(cgroupRoot, "cpu.max")); ok {
			fields := strings.Fields(raw)
			if len(fields) >= 2 && fields[0] != "max" {
				quota, err1 := strconv.ParseFloat(fields[0], 64)
				period, err2 := strconv.ParseFloat(fields[1], 64)
				if err1 == nil && err2 == nil && quota > 0 && period > 0 {
					st.CPUQuotaCores = quota / period
				}
			}
		}
		if v, ok := readInt64File(filepath.Join(cgroupRoot, "memory.current")); ok {
			st.MemoryUsageBytes = v
		}
		if v, ok := readInt64File(filepath.Join(cgroupRoot, "memory.max")); ok {
			st.MemoryMaxBytes = v
		}
		return st
	}

	// Fallback to cgroup v1 controllers.
	pidsCur, hasPids := readInt64File(filepath.Join(cgroupRoot, "pids", "pids.current"))
	memUsage, hasMem := readInt64File(filepath.Join(cgroupRoot, "memory", "memory.usage_in_bytes"))
	if hasPids || hasMem {
		st := CgroupStats{Version: "v1"}
		if hasPids {
			st.PidsCurrent = pidsCur
		}
		if raw, ok := readTrimmedFile(filepath.Join(cgroupRoot, "pids", "pids.max")); ok {
			st.PidsMax = raw
		}
		if hasMem {
			st.MemoryUsageBytes = memUsage
		}
		if v, ok := readInt64File(filepath.Join(cgroupRoot, "memory", "memory.limit_in_bytes")); ok {
			st.MemoryMaxBytes = v
		}
		q, ok1 := readInt64File(filepath.Join(cgroupRoot, "cpu", "cpu.cfs_quota_us"))
		p, ok2 := readInt64File(filepath.Join(cgroupRoot, "cpu", "cpu.cfs_period_us"))
		if ok1 && ok2 && q > 0 && p > 0 {
			st.CPUQuotaCores = float64(q) / float64(p)
		}
		return st
	}

	return CgroupStats{Version: "unavailable"}
}

// CountZombieProcesses inspects /proc/<pid>/stat to count zombie ('Z') processes.
func CountZombieProcesses(procRoot string) ZombieStats {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return ZombieStats{Available: false}
	}
	zombies := 0
	foundAnyPID := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		foundAnyPID = true
		data, readErr := os.ReadFile(filepath.Join(procRoot, entry.Name(), "stat"))
		if readErr != nil {
			continue
		}
		s := string(data)
		// Format: "<pid> (<comm>) <state> ..."
		if rp := strings.LastIndexByte(s, ')'); rp >= 0 && rp+2 < len(s) {
			fields := strings.Fields(s[rp+1:])
			if len(fields) > 0 && fields[0] == "Z" {
				zombies++
			}
		}
	}
	if !foundAnyPID {
		return ZombieStats{Available: false}
	}
	return ZombieStats{Available: true, Count: zombies}
}

func probeDockerHealth(ctx context.Context) string {
	if _, err := exec.LookPath("docker"); err != nil {
		return "unavailable"
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := exec.CommandContext(probeCtx, "docker", "info", "--format", "{{.ServerVersion}}").Run(); err != nil {
		return "unavailable"
	}
	return "ok"
}

func readTrimmedFile(p string) (string, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func readInt64File(p string) (int64, bool) {
	raw, ok := readTrimmedFile(p)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func scanDirStats(dir string) (int, int64) {
	if strings.TrimSpace(dir) == "" {
		return 0, 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	count := 0
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			count++
			total += info.Size()
		}
	}
	return count, total
}

func dirSizeBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, statErr := d.Info(); statErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

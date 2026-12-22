package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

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
		dockerStatus = probeDockerHealthWithEnv(ctx, filteredDockerEnv(m.output))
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

// teaValueTakingFlag reports whether a tea CLI option consumes the immediately following
// argv token as its value so a value equal to "--" is never treated as the option terminator.
func teaValueTakingFlag(arg string) bool {
	if strings.Contains(arg, "=") {
		return false
	}
	switch arg {
	case "-r", "--repo",
		"-l", "--login",
		"-t", "--title",
		"-d", "--description",
		"--body",
		"-n", "--note",
		"--tag", "--target",
		"--head", "--base",
		"--labels", "--add-labels", "--remove-labels",
		"--milestone", "--state", "--limit",
		"--deadline", "--style",
		"-o", "--output",
		"--fields":
		return true
	default:
		return false
	}
}

// insertTeaLoginFlag inserts "--login <loginName>" before the first "--" option terminator
// (or appends it at the end if no "--" is present) so positional operands after "--" stay protected.
func insertTeaLoginFlag(args []string, loginName string) []string {
	out := make([]string, 0, len(args)+2)
	skipNext := false
	for i, a := range args {
		if skipNext {
			out = append(out, a)
			skipNext = false
			continue
		}
		//Why: Only treat "--" as the option terminator when it is not the value of a preceding
		// value-taking tea flag (e.g. "--description --"), preventing "--login" injection into values.
		if a == "--" {
			out = append(out, "--login", loginName)
			out = append(out, args[i:]...)
			return out
		}
		out = append(out, a)
		if teaValueTakingFlag(a) {
			skipNext = true
		}
	}
	return append(out, "--login", loginName)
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

var defaultSensitiveEnvKeywords = []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"}

// Why: Strip control-plane secrets before invoking the docker CLI subprocess so
// neither health probes nor prune jobs inherit credentials from os.Environ().
func filteredDockerEnv(out *security.OutputProcessor) []string {
	if out == nil {
		// Fall back to standard sensitive env keywords when no configured processor is supplied.
		out = security.NewOutputProcessor("", 0, defaultSensitiveEnvKeywords)
	}
	return out.FilterEnv(os.Environ())
}

func probeDockerHealthWithEnv(ctx context.Context, env []string) string {
	if _, err := exec.LookPath("docker"); err != nil {
		return "unavailable"
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "docker", "info", "--format", "{{.ServerVersion}}")
	cmd.Env = env
	if err := cmd.Run(); err != nil {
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

package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadCgroupStatsV2V1AndFallback(t *testing.T) {
	// 1. cgroup v2
	v2Dir := t.TempDir()
	write := func(dir, name, content string) {
		t.Helper()
		full := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(v2Dir, "cgroup.controllers", "cpu memory pids\n")
	write(v2Dir, "pids.current", "42\n")
	write(v2Dir, "pids.max", "512\n")
	write(v2Dir, "cpu.max", "200000 100000\n")
	write(v2Dir, "memory.current", "104857600\n")
	write(v2Dir, "memory.max", "1073741824\n")

	stV2 := ReadCgroupStats(v2Dir)
	if stV2.Version != "v2" || stV2.PidsCurrent != 42 || stV2.PidsMax != "512" || stV2.CPUQuotaCores != 2.0 || stV2.MemoryUsageBytes != 104857600 {
		t.Fatalf("unexpected cgroup v2 stats: %+v", stV2)
	}

	// 2. cgroup v1
	v1Dir := t.TempDir()
	write(v1Dir, "pids/pids.current", "17\n")
	write(v1Dir, "pids/pids.max", "256\n")
	write(v1Dir, "cpu/cpu.cfs_quota_us", "150000\n")
	write(v1Dir, "cpu/cpu.cfs_period_us", "100000\n")
	write(v1Dir, "memory/memory.usage_in_bytes", "52428800\n")
	write(v1Dir, "memory/memory.limit_in_bytes", "536870912\n")

	stV1 := ReadCgroupStats(v1Dir)
	if stV1.Version != "v1" || stV1.PidsCurrent != 17 || stV1.PidsMax != "256" || stV1.CPUQuotaCores != 1.5 || stV1.MemoryUsageBytes != 52428800 {
		t.Fatalf("unexpected cgroup v1 stats: %+v", stV1)
	}

	// 3. Unavailable fallback
	stNone := ReadCgroupStats(filepath.Join(t.TempDir(), "missing"))
	if stNone.Version != "unavailable" {
		t.Fatalf("expected unavailable cgroup stats, got: %+v", stNone)
	}
}

func TestCountZombieProcessesAndGracefulFallback(t *testing.T) {
	procDir := t.TempDir()
	for pid, stat := range map[string]string{
		"100": "100 (init) S 0 1 1 0\n",
		"101": "101 (defunct proc) Z 100 101 100 0\n",
		"102": "102 (worker) R 100 102 100 0\n",
	} {
		dir := filepath.Join(procDir, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	z := CountZombieProcesses(procDir)
	if !z.Available || z.Count != 1 {
		t.Fatalf("expected 1 zombie, got: %+v", z)
	}

	zNone := CountZombieProcesses(filepath.Join(t.TempDir(), "nonexistent"))
	if zNone.Available {
		t.Fatalf("expected unavailable procfs, got: %+v", zNone)
	}
}

func TestRuntimeGCDryRunRealCleanupAndActiveLifecycle(t *testing.T) {
	root := t.TempDir()
	logDir := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(logDir, 16384, nil)
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         2,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		TaskLogRetention:   time.Hour,
	})

	// Create an orphan review worktree and an expired log + fresh log
	orphanDir := filepath.Join(root, security.ReviewWorktreeDirName, "rev-orphan-1")
	if err := os.MkdirAll(orphanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "snap.txt"), []byte("stale worktree"), 0o644); err != nil {
		t.Fatal(err)
	}

	oldLog := filepath.Join(logDir, "old-task.log")
	if err := os.WriteFile(oldLog, []byte("expired log contents"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(oldLog, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	freshLog := filepath.Join(logDir, "fresh-task.log")
	if err := os.WriteFile(freshLog, []byte("fresh log"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Mark an active lifecycle lock to verify skipped_active_locked accounting
	mgr.mu.Lock()
	mgr.activeLifecycle[filepath.Join(root, "github.com", "org", "busy")] = 1
	mgr.mu.Unlock()

	ctx := context.Background()

	// Invalid scope rejected
	if _, err := mgr.RunRuntimeGC(ctx, []string{"rm_rf_everything"}, true, time.Hour); err == nil {
		t.Fatal("expected invalid gc scope to be rejected")
	}

	// 1. Dry-run previews without deleting anything
	dryRes, err := mgr.RunRuntimeGC(ctx, nil, true, time.Hour)
	if err != nil {
		t.Fatalf("RunRuntimeGC(dry_run=true): %v", err)
	}
	if !dryRes.DryRun || dryRes.SkippedActiveLocked < 1 || dryRes.EstimatedReclaimB <= 0 || dryRes.ReclaimedBytes != 0 {
		t.Fatalf("unexpected dry_run GC result: %+v", dryRes)
	}
	if _, err := os.Stat(orphanDir); err != nil {
		t.Fatalf("dry_run deleted orphanDir: %v", err)
	}
	if _, err := os.Stat(oldLog); err != nil {
		t.Fatalf("dry_run deleted oldLog: %v", err)
	}

	// 2. Real GC removes orphanDir and oldLog while keeping freshLog
	realRes, err := mgr.RunRuntimeGC(ctx, []string{GCScopeOrphanReviewWorktrees, GCScopeExpiredLogs}, false, time.Hour)
	if err != nil {
		t.Fatalf("RunRuntimeGC(dry_run=false): %v", err)
	}
	if realRes.DryRun || realRes.ReclaimedBytes <= 0 {
		t.Fatalf("unexpected real GC result: %+v", realRes)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatal("expected orphan review worktree to be removed")
	}
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatal("expected expired log to be removed")
	}
	if _, err := os.Stat(freshLog); err != nil {
		t.Fatalf("expected fresh log to be preserved: %v", err)
	}

	// 3. Active review worktree registered via RegisterActiveReviewWorktree must NEVER be deleted by GC.
	activeWT := filepath.Join(root, security.ReviewWorktreeDirName, "rev-1-1797322361437000000")
	if err := os.MkdirAll(activeWT, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(activeWT, "code.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unreg := mgr.RegisterActiveReviewWorktree(activeWT)
	gcWhileActive, err := mgr.RunRuntimeGC(ctx, []string{GCScopeOrphanReviewWorktrees}, false, time.Hour)
	if err != nil {
		t.Fatalf("RunRuntimeGC while review worktree active: %v", err)
	}
	if gcWhileActive.SkippedActiveLocked < 1 {
		t.Fatalf("expected active review worktree to be counted in SkippedActiveLocked, got %+v", gcWhileActive)
	}
	if _, err := os.Stat(activeWT); err != nil {
		t.Fatalf("expected active review worktree to be preserved during GC: %v", err)
	}
	unreg()
	// Once released, GC reclaims it.
	if _, err := mgr.RunRuntimeGC(ctx, []string{GCScopeOrphanReviewWorktrees}, false, time.Hour); err != nil {
		t.Fatalf("RunRuntimeGC after review worktree released: %v", err)
	}
	if _, err := os.Stat(activeWT); !os.IsNotExist(err) {
		t.Fatal("expected released review worktree to be reclaimed by GC")
	}
}

func TestRuntimeGCOrphanReviewWorktreePruneFailurePreservesReclaimedBytes(t *testing.T) {
	root := t.TempDir()
	logDir := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(logDir, 16384, nil)
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         2,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})

	// Create a fake main repo with a valid .git/config (passes ValidateRepoGitConfig)
	// but without a valid HEAD/objects so `git worktree prune` exits non-zero.
	mainRepo := filepath.Join(root, "github.com", "org", "broken-repo")
	if err := os.MkdirAll(filepath.Join(mainRepo, ".git", "worktrees", "rev-orphan-prune"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainRepo, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	orphanDir := filepath.Join(root, security.ReviewWorktreeDirName, "rev-orphan-prune")
	if err := os.MkdirAll(orphanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitPtr := "gitdir: " + filepath.Join(mainRepo, ".git", "worktrees", "rev-orphan-prune") + "\n"
	if err := os.WriteFile(filepath.Join(orphanDir, ".git"), []byte(gitPtr), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "payload.txt"), []byte("reclaimable bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := mgr.RunRuntimeGC(context.Background(), []string{GCScopeOrphanReviewWorktrees}, false, time.Hour)
	if err != nil {
		t.Fatalf("RunRuntimeGC: %v", err)
	}
	if _, statErr := os.Stat(orphanDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected orphan worktree to be removed, statErr=%v", statErr)
	}
	if res.ReclaimedBytes <= 0 {
		t.Fatalf("expected ReclaimedBytes > 0 despite prune failure, got %+v", res)
	}
	if len(res.Items) != 1 || res.Items[0].Action != "removed" || !strings.Contains(res.Items[0].Detail, "git worktree prune failed") {
		t.Fatalf("expected Action=removed with prune warning Detail, got %+v", res.Items)
	}
}

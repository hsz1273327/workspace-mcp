//go:build linux

package task

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func waitForPIDFile(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			s := strings.TrimSpace(string(raw))
			if pid, convErr := strconv.Atoi(s); convErr == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for valid PID file %q", path)
	return 0
}

func assertProcessDead(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		// Check if zombie (already terminated, awaiting init reap).
		if statBytes, statErr := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); statErr == nil {
			s := string(statBytes)
			if idx := strings.LastIndex(s, ") "); idx != -1 && idx+2 < len(s) && s[idx+2] == 'Z' {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("detached descendant pid %d remained alive after task cleanup", pid)
}

func TestDirectModeRunBashKillsDetachedDescendantR7(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}

	wsRoot := t.TempDir()
	proj := "github.com/org/r7-detached-sync"
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	defer mgr.Shutdown()

	t.Run("normal_exit", func(t *testing.T) {
		pidFile := filepath.Join(repoDir, "detached_normal.pid")
		script := `setsid sh -c 'echo $$ > "$1"; exec sleep 60' _ "` + pidFile + `" </dev/null >/dev/null 2>&1 &
for i in $(seq 1 40); do [ -s "` + pidFile + `" ] && break; sleep 0.02; done`
		res, err := mgr.RunBash(context.Background(), proj, proj, script, 5*time.Second)
		if err != nil {
			t.Fatalf("RunBash: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("RunBash exit=%d output=%q", res.ExitCode, res.Output)
		}
		pid := waitForPIDFile(t, pidFile, time.Second)
		assertProcessDead(t, pid, 2*time.Second)
	})

	t.Run("timeout", func(t *testing.T) {
		pidFile := filepath.Join(repoDir, "detached_timeout.pid")
		script := `setsid sh -c 'echo $$ > "$1"; exec sleep 60' _ "` + pidFile + `" </dev/null >/dev/null 2>&1 &
sleep 30`
		res, err := mgr.RunBash(context.Background(), proj, proj, script, 600*time.Millisecond)
		if err != nil {
			t.Fatalf("RunBash timeout: %v", err)
		}
		if !res.TimedOut {
			t.Fatalf("expected TimedOut=true, got %+v", res)
		}
		pid := waitForPIDFile(t, pidFile, time.Second)
		assertProcessDead(t, pid, 2*time.Second)
	})
}

func TestDirectModeStartBGKillsDetachedDescendantR7(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}

	wsRoot := t.TempDir()
	proj := "github.com/org/r7-detached-bg"
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		DefaultBGTimeout: 30 * time.Second,
		MaxBGTimeout:     60 * time.Second,
		Sandbox:          security.SandboxConfig{Mode: security.SandboxOff},
	})
	defer mgr.Shutdown()

	pidFile := filepath.Join(repoDir, "detached_bg.pid")
	cmdStr := `setsid sh -c 'echo $$ > "$1"; exec sleep 60' _ "` + pidFile + `" </dev/null >/dev/null 2>&1 &
sleep 30`
	info, err := mgr.StartBG(proj, proj, cmdStr, 30*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}

	pid := waitForPIDFile(t, pidFile, 3*time.Second)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("detached pid %d not alive before KillBG: %v", pid, err)
	}

	if _, err := mgr.KillBG(info.ID); err != nil {
		t.Fatalf("KillBG: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		waitRes, waitErr := mgr.WaitBG(context.Background(), info.ID, 0, 1024, 500*time.Millisecond)
		if waitErr != nil {
			t.Fatalf("WaitBG: %v", waitErr)
		}
		if waitRes.Task.Status != BGStatusRunning {
			break
		}
	}

	assertProcessDead(t, pid, 2*time.Second)
}

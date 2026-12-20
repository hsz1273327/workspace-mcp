package subagent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
)

func TestKillDirectTaggedProcessesKillsDetachedChild(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only /proc tagged descendant sweep")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}
	runID := "test-r44-detached-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	pidFile := filepath.Join(t.TempDir(), "child.pid")

	cmd := exec.Command("sh", "-c", `setsid sh -c 'echo $$ > "$1"; sleep 30' _ "$1" </dev/null >/dev/null 2>&1 &`, "_", pidFile)
	cmd.Env = append(os.Environ(), subagentRunIDEnv+"="+runID)
	if err := cmd.Run(); err != nil {
		t.Fatalf("spawn detached child: %v", err)
	}

	var childPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if p, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && p > 1 {
				childPID = p
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatal("detached child PID was not recorded")
	}
	t.Cleanup(func() {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
	})

	if err := syscall.Kill(childPID, 0); err != nil {
		t.Fatalf("expected detached child %d to be alive before sweep: %v", childPID, err)
	}

	_ = procutil.KillTaggedProcesses(subagentRunIDEnv, runID, syscall.SIGKILL)

	waitDead := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDead) {
		if err := syscall.Kill(childPID, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected detached child %d to be killed by KillTaggedProcesses", childPID)
}

func TestResolveRolePolicyRejectsOverlappingWildcardOverrides(t *testing.T) {
	cfg := config.SubagentConfig{
		Roles: map[string]config.SubagentRoleConfig{
			"assistant": {
				ExecMode:           "subagent",
				WritablePaths:      []string{"internal/helper/**"},
				DeniedPaths:        []string{".github/**", "Dockerfile", "*.env", "config/**/*.env"},
				AllowWriteOverride: true,
			},
		},
	}

	blocked := []string{
		"**",
		"*",
		".github/**",
		".github/workflows/*.yml",
		"Docker*",
		"*.env",
		"prod.env",
		"config/**/prod.env",
	}
	for _, ov := range blocked {
		if _, err := ResolveRolePolicy(cfg, "assistant", []string{ov}); err == nil {
			t.Errorf("expected override %q to be rejected as overlapping denied_paths", ov)
		}
	}

	allowed := []string{
		"internal/helper/**",
		"docs/*.md",
		"cmd/app/main.go",
	}
	for _, ov := range allowed {
		if _, err := ResolveRolePolicy(cfg, "assistant", []string{ov}); err != nil {
			t.Errorf("expected disjoint override %q to be accepted, got: %v", ov, err)
		}
	}
}

func TestScopedDockerMountsAndLandlockRespectDeniedPaths(t *testing.T) {
	repo := t.TempDir()
	for _, rel := range []string{
		".git/config",
		"Dockerfile",
		"internal/app/main.go",
		"internal/secret/key.txt",
	} {
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	denied := []string{".git", ".git/**", "internal/secret", "internal/secret/**", "Dockerfile"}

	rwDirs := DeriveLandlockRWDirsWithDenied(repo, []string{"internal/app/**", "internal/secret/**"}, denied)
	hasApp := false
	for _, d := range rwDirs {
		if d == filepath.Join(repo, "internal/app") {
			hasApp = true
		}
		if d == filepath.Join(repo, "internal/secret") {
			t.Fatalf("expected denied dir internal/secret to be excluded from Landlock RW dirs: %v", rwDirs)
		}
	}
	if !hasApp {
		t.Fatalf("expected internal/app in Landlock RW dirs, got: %v", rwDirs)
	}

	mounts := buildScopedDockerRepoMountsWithDenied(repo, []string{"internal/**"}, denied)
	joined := strings.Join(mounts, " ")
	wantSecretRO := filepath.Join(repo, "internal/secret") + ":" + filepath.Join(repo, "internal/secret") + ":ro"
	if !strings.Contains(joined, wantSecretRO) {
		t.Fatalf("expected denied dir :ro overlay %q in mounts: %s", wantSecretRO, joined)
	}
	wantDockerRO := filepath.Join(repo, "Dockerfile") + ":" + filepath.Join(repo, "Dockerfile") + ":ro"
	if !strings.Contains(joined, wantDockerRO) {
		t.Fatalf("expected denied file :ro overlay %q in mounts: %s", wantDockerRO, joined)
	}
}

func TestEngineRunTimeoutKillsEnvScrubbedSamePGIDChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix process group test")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(repo, "child.pid")
	fakePi := filepath.Join(root, "fake-pi.sh")
	script := "#!/bin/sh\nenv -u " + subagentRunIDEnv + " sh -c 'echo $$ > \"$1\"; sleep 30' _ '" + pidFile + "' </dev/null >/dev/null 2>&1 &\nsleep 30\n"
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TEST_R5_SUBAGENT_KEY", "dummy-secret")
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         fakePi,
		APIKeyEnvs:     []string{"TEST_R5_SUBAGENT_KEY"},
		DefaultTimeout: config.Duration{Duration: 400 * time.Millisecond},
		MaxTimeout:     config.Duration{Duration: 2 * time.Second},
	}, root, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	_, _ = eng.Run(context.Background(), RunRequest{
		Mode:    ModeDispatch,
		WorkDir: repo,
		Prompt:  "trigger timeout",
		Timeout: 400 * time.Millisecond,
	})

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid file: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || childPID <= 1 {
		t.Fatalf("invalid child pid %q: %v", string(raw), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if killErr := syscall.Kill(childPID, 0); errors.Is(killErr, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("env-scrubbed same-PGID child %d survived Engine.Run timeout", childPID)
}


func TestEngineRunLeaderExitKillsEnvScrubbedSamePGIDChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix process group test")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(repo, "child.pid")
	fakePi := filepath.Join(root, "fake-pi-exit.sh")
	script := "#!/bin/sh\nenv -u " + subagentRunIDEnv + " sh -c 'echo $$ > \"$1\"; sleep 30' _ '" + pidFile + "' </dev/null >/dev/null 2>&1 &\nwhile [ ! -s '" + pidFile + "' ]; do sleep 0.01; done\nexit 0\n"
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TEST_R11_SUBAGENT_KEY", "dummy-secret")
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         fakePi,
		APIKeyEnvs:     []string{"TEST_R11_SUBAGENT_KEY"},
		DefaultTimeout: config.Duration{Duration: 2 * time.Second},
		MaxTimeout:     config.Duration{Duration: 5 * time.Second},
	}, root, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	_, err = eng.Run(context.Background(), RunRequest{
		Mode:    ModeDispatch,
		WorkDir: repo,
		Prompt:  "leader exits immediately",
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid file: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || childPID <= 1 {
		t.Fatalf("invalid child pid %q: %v", string(raw), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if killErr := syscall.Kill(childPID, 0); errors.Is(killErr, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("env-scrubbed same-PGID child %d survived Engine.Run after leader exit", childPID)
}

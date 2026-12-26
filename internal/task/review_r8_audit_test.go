package task

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	wsruntime "github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestR8LaunchBGTaskRejectsPrePlantedSymlinkAndPreservesDir(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	logDir := t.TempDir()

	proj := "github.com/org/repo"
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, wsruntime.NewRouter(wsruntime.ModeDirect, nil, ""), security.NewOutputProcessor(logDir, 4096, nil), Limits{
		MaxBGTasks:   4,
		MaxBGTimeout: 10 * time.Second,
		Sandbox:      security.SandboxConfig{Mode: security.SandboxOff},
	})
	_ = repoRoot
	defer mgr.Shutdown()

	// 1. Pre-plant a directory at bg-1.log: launchBGTask must fail closed and
	// cleanupOnFailure must NOT remove the pre-existing directory.
	dirTrap := filepath.Join(logDir, "bg-1.log")
	if err := os.Mkdir(dirTrap, 0o700); err != nil {
		t.Fatalf("mkdir dirTrap: %v", err)
	}
	if _, err := mgr.StartBG(proj, proj, "echo hi", 5*time.Second); err == nil {
		t.Fatalf("expected StartBG to reject pre-existing directory at bg-1.log")
	}
	if info, statErr := os.Lstat(dirTrap); statErr != nil || !info.IsDir() {
		t.Fatalf("expected pre-existing directory %q to remain intact, statErr=%v", dirTrap, statErr)
	}

	// 2. Pre-plant a symlink at bg-2.log: launchBGTask must fail closed and
	// never truncate or overwrite the symlink target.
	if runtime.GOOS != "windows" {
		victim := filepath.Join(t.TempDir(), "victim.txt")
		if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
			t.Fatalf("write victim: %v", err)
		}
		linkTrap := filepath.Join(logDir, "bg-2.log")
		if err := os.Symlink(victim, linkTrap); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := mgr.StartBG(proj, proj, "echo pwned", 5*time.Second); err == nil {
			t.Fatalf("expected StartBG to reject pre-existing symlink at bg-2.log")
		}
		got, readErr := os.ReadFile(victim)
		if readErr != nil || string(got) != "untouched" {
			t.Fatalf("symlink target was modified: content=%q err=%v", string(got), readErr)
		}
	}
}

func TestR8LogReadersRejectSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test on unix")
	}
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret.jsonl")
	secretLine := "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"leaked-secret\"}]}}\n"
	if err := os.WriteFile(secret, []byte(secretLine), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	link := filepath.Join(dir, "rev-1.log")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if hdr := readLogHeader(link, 256); len(hdr) != 0 {
		t.Fatalf("expected readLogHeader to reject symlink, got %q", string(hdr))
	}

	bt := &bgTask{buf: newLockedBuffer(4096, nil)}
	if summary := extractLiveSubagentSummary(bt, link, true); summary != "" {
		t.Fatalf("expected extractLiveSubagentSummary to reject symlink, got %q", summary)
	}
}

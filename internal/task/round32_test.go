package task

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound32_GHRepoClonePositionalBypassBlocked(t *testing.T) {
	workDir := t.TempDir()

	blocked := [][]string{
		{"repo", "clone", "--branch", "main", "https://github.com/o/r.git", "/tmp/outside"},
		{"repo", "clone", "--depth", "1", "https://github.com/o/r.git", "../../outside"},
		{"repo", "clone", "https://github.com/o/r.git", "--branch", "main", "/tmp/outside"},
		{"repo", "clone", "--upstream-remote-name", "up", "o/r", "../escape"},
		{"repo", "clone", "--unknown-flag", "val", "o/r", "/tmp/outside"},
		{"gist", "clone", "--unknown-flag", "val", "abc123", "/tmp/outside"},
	}
	for _, args := range blocked {
		if err := validateCLIFilePathFlagsInDir("gh", args, workDir); err == nil {
			t.Errorf("expected gh %v to be blocked, got nil", args)
		}
	}

	allowed := [][]string{
		{"repo", "clone", "--branch", "main", "https://github.com/o/r.git", "local-subdir"},
		{"repo", "clone", "--depth", "1", "o/r", "sub/dir"},
	}
	for _, args := range allowed {
		if err := validateCLIFilePathFlagsInDir("gh", args, workDir); err != nil {
			t.Errorf("expected gh %v to be allowed, got: %v", args, err)
		}
	}
}

func TestRound32_BeginRepoWriteActivitySerializesConcurrentWriters(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), nil, Limits{})
	defer mgr.Shutdown()

	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := mgr.BeginRepoWriteActivity("github.com/org/repo")
			if err != nil {
				t.Errorf("BeginRepoWriteActivity failed: %v", err)
				return
			}
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)
			release()
		}()
	}
	wg.Wait()

	if got := maxActive.Load(); got != 1 {
		t.Fatalf("expected concurrent BeginRepoWriteActivity calls to be serialized (maxActive=1), got %d", got)
	}
}

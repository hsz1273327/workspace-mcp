package task

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestControlCredentialsAllowedHostsConcurrentRace(t *testing.T) {
	cc := &ControlCredentials{
		gitUserName:  "bot",
		gitUserEmail: "bot@example.com",
		isolateGit:   true,
		allowedHosts: newCloneHostSet(false),
	}

	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(nil, nil, outProc, Limits{
		MaxBGTasks:       2,
		TaskLogRetention: time.Hour,
	})
	mgr.SetCredentials(cc)

	const workers = 4
	const iters = 150
	var wg sync.WaitGroup

	// Writers concurrently mutating allowedHosts via Manager and ControlCredentials.
	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				host := fmt.Sprintf("git-%d-%d.internal.example", w, i%25)
				if i%2 == 0 {
					mgr.SetAllowedCloneHosts(host)
				} else {
					cc.AddAllowedHosts(host + ":8443")
				}
			}
		}()
	}

	// Readers concurrently inspecting allowedHosts during git command preparation and listing.
	for r := 0; r < workers; r++ {
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				host := fmt.Sprintf("git-%d-%d.internal.example", r, i%25)
				_ = cc.AllowedGitHosts()
				_ = cc.isTrustedGlobalHost(host, host)
				_, _ = cc.PrepareCommandForHost("git", host, nil, []string{"status"})
			}
		}()
	}

	wg.Wait()

	if !cc.isTrustedGlobalHost("git-0-0.internal.example", "git-0-0.internal.example") {
		t.Fatalf("expected dynamically registered host to be trusted")
	}
}

func TestCleanExpiredLogsUsesNoFollow(t *testing.T) {
	logDir := t.TempDir()
	victimDir := t.TempDir()

	expiredLog := filepath.Join(logDir, "bg-old.log")
	if err := os.WriteFile(expiredLog, []byte("old log"), 0o600); err != nil {
		t.Fatalf("write expired log: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(expiredLog, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes expired log: %v", err)
	}

	victimFile := filepath.Join(victimDir, "victim.txt")
	if err := os.WriteFile(victimFile, []byte("keep me"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symlinkLog := filepath.Join(logDir, "bg-link.log")
	if err := os.Symlink(victimFile, symlinkLog); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	outProc := security.NewOutputProcessor(logDir, 4096, nil)
	mgr := NewManager(nil, nil, outProc, Limits{
		MaxBGTasks:       2,
		TaskLogRetention: 30 * time.Minute,
	})

	removed := mgr.CleanExpiredLogs(time.Now())
	if removed != 1 {
		t.Fatalf("expected 1 regular expired log removed, got %d", removed)
	}
	if _, err := os.Stat(expiredLog); !os.IsNotExist(err) {
		t.Fatalf("expected expired regular log to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("expected symlink target to remain untouched, stat err=%v", err)
	}
}

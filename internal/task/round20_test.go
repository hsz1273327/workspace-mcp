package task

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestStartCloneBG_FailedCloneReleasesLockAndRemovesPartialDirBeforeWaitBGReturns(t *testing.T) {
	wsRoot := t.TempDir()
	// Serve an HTTP 500 server on loopback so git clone fails fast without network access.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "repo unavailable", http.StatusInternalServerError)
	}))
	defer srv.Close()

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{
		MaxBGTasks: 8,
	})
	defer mgr.Shutdown()

	cloneURL := srv.URL + "/org/failing-repo.git"
	res, err := mgr.CloneRepoWithOptions(context.Background(), CloneRepoOptions{
		URL:        cloneURL,
		Background: true,
		Timeout:    15 * time.Second,
	})
	if err != nil {
		t.Fatalf("CloneRepo(background=true): %v", err)
	}

	poll, err := mgr.WaitBG(context.Background(), res.TaskID, 0, 16384, 15*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if poll.Task.Status == BGStatusRunning || poll.Task.Status == BGStatusCompleted {
		t.Fatalf("expected failed clone status, got %q", poll.Task.Status)
	}

	// Immediately after WaitBG returns, partial target directory must be gone
	// and clone lock must already be released so an immediate retry is not blocked.
	if _, statErr := os.Stat(res.WorkDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected failed clone targetDir %q to be removed before WaitBG returned, statErr=%v", res.WorkDir, statErr)
	}

	retryRes, retryErr := mgr.CloneRepoWithOptions(context.Background(), CloneRepoOptions{
		URL:        cloneURL,
		Background: true,
		Timeout:    15 * time.Second,
	})
	if retryErr != nil {
		if strings.Contains(retryErr.Error(), "already in progress") || strings.Contains(retryErr.Error(), "already exists") {
			t.Fatalf("immediate retry after failed BG clone hit stale lock/dir race: %v", retryErr)
		}
		t.Fatalf("unexpected retry error: %v", retryErr)
	}
	_, _ = mgr.WaitBG(context.Background(), retryRes.TaskID, 0, 4096, 15*time.Second)
}

func TestWatchBGTask_FinalizesOnCompleteBeforeTerminalStatusAndKillBGWaits(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{
		MaxBGTasks: 8,
	})
	defer mgr.Shutdown()

	var onCompleteDone atomic.Bool
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "ext",
		Project:      "github.com/org/repo",
		RepoRoot:     repoRoot,
		WorkDir:      repoRoot,
		CommandLabel: "test-finalize-order",
		Timeout:      10 * time.Second,
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 0.05")
			cmd.Dir = repoRoot
			return cmd, nil, nil
		},
		OnComplete: func(_ BGStatus) {
			time.Sleep(150 * time.Millisecond)
			onCompleteDone.Store(true)
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}

	// Wait briefly so the child exits and enters OnComplete, then call KillBGAuthorized.
	time.Sleep(80 * time.Millisecond)
	snap, err := mgr.KillBGAuthorized(info.ID, nil)
	if err != nil {
		t.Fatalf("KillBGAuthorized: %v", err)
	}
	if snap.Status == BGStatusRunning {
		t.Fatalf("expected terminal status after KillBGAuthorized, got %q", snap.Status)
	}
	if !onCompleteDone.Load() {
		t.Fatal("KillBGAuthorized returned before OnComplete finished")
	}
}

package task

import (
	"context"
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

func TestStartExternalBGCustomCancelInvokedAtMostOnceOnKill(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(t.TempDir(), 65536, nil)
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	t.Cleanup(mgr.Shutdown)

	var cancelCount atomic.Int32
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Project:      "github.com/acme/demo",
		WorkDir:      repoDir,
		RepoRoot:     repoDir,
		CommandLabel: "sleep",
		RuntimeMode:  runtime.ModeDirect,
		Timeout:      30 * time.Second,
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(ctx, "sleep", "30")
			return cmd, func() { cancelCount.Add(1) }, nil
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG failed: %v", err)
	}

	if _, err := mgr.KillBG(info.ID); err != nil {
		t.Fatalf("KillBG failed: %v", err)
	}
	if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatalf("WaitBG failed: %v", err)
	}
	if got := cancelCount.Load(); got != 1 {
		t.Fatalf("expected customCancel to be invoked exactly once on kill, got %d", got)
	}
}

type staticCommitDocSource map[string][]byte

func (s staticCommitDocSource) Exists(relPath string) (bool, error) {
	_, ok := s[relPath]
	return ok, nil
}

func (s staticCommitDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	data, ok := s[relPath]
	if !ok {
		return nil, false, nil
	}
	if int64(len(data)) > maxBytes {
		data = data[:maxBytes]
	}
	return data, true, nil
}

func TestCheckTopRelativeMarkdownLinksHandlesLongFirstLine(t *testing.T) {
	// Build a single 64 KiB line ending with a broken relative markdown link.
	link := "[broken](missing.md)"
	longLine := strings.Repeat("a", 64*1024-len(link)) + link
	src := staticCommitDocSource{"README.md": []byte(longLine)}
	broken, err := checkTopRelativeMarkdownLinks(src, "README.md")
	if err != nil {
		t.Fatalf("checkTopRelativeMarkdownLinks returned error: %v", err)
	}
	if len(broken) != 1 || broken[0] != "missing.md" {
		t.Fatalf("expected broken link [missing.md] on 64KiB line, got %v", broken)
	}
}

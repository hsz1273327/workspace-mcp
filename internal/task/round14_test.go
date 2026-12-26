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

func TestGitCommitPolicy_Round14BundledShortFlags(t *testing.T) {
	for _, args := range [][]string{
		{"commit", "-am", "--help"},
		{"commit", "-am", "--dry-run"},
		{"commit", "-aF", "--help"},
		{"commit", "-sC", "--dry-run"},
	} {
		ok, _ := isGitCommitCommand(args)
		if !ok {
			t.Errorf("expected isGitCommitCommand(%v) == true, got false", args)
		}
	}

	if ps := extractCommitPathspecs([]string{"-am", "commit message"}); len(ps) != 0 {
		t.Errorf("expected no pathspecs for -am message, got %v", ps)
	}
	if ps := extractCommitPathspecs([]string{"-am", "commit message", "README.md"}); len(ps) != 1 || ps[0] != "README.md" {
		t.Errorf("expected [README.md], got %v", ps)
	}
	if commitHasAllFlag([]string{"-mabc"}) {
		t.Error("expected -mabc not to match -a flag")
	}
	if !commitHasAllFlag([]string{"-am", "msg"}) {
		t.Error("expected -am msg to match -a flag")
	}
}

func TestSubagentBridge_FailClosedAfterConfigDeletion(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	dcDir := filepath.Join(repoRoot, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dcPath := filepath.Join(dcDir, "devcontainer.json")
	if err := os.WriteFile(dcPath, []byte(`{"image":"golang:1.24"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, "")
	mgr := NewManager(guard, router, nil, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
	})

	bridge, err := mgr.StartSubagentDevContainerBridge(context.Background(), "github.com/acme/demo", repoRoot, repoRoot)
	if err != nil {
		t.Fatalf("StartSubagentDevContainerBridge: %v", err)
	}
	defer bridge.Close()

	// Simulate subagent deleting .devcontainer/devcontainer.json before first dc-exec call.
	if err := os.Remove(dcPath); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.runBashFromBridge(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo pwn", 5*time.Second, ""); err == nil {
		t.Fatal("expected runBashFromBridge to fail closed after .devcontainer/devcontainer.json removal, got nil")
	}
}

func TestRunRuntimeGC_SkipsExpiredLogsWhenRetentionDisabled(t *testing.T) {
	logDir := t.TempDir()
	oldLog := filepath.Join(logDir, "bg-old.log")
	if err := os.WriteFile(oldLog, []byte("old log content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(oldLog, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	out := security.NewOutputProcessor(logDir, 4096, nil)
	m := NewManager(nil, nil, out, Limits{TaskLogRetention: 0})
	res, err := m.RunRuntimeGC(context.Background(), []string{GCScopeExpiredLogs}, false, time.Hour)
	if err != nil {
		t.Fatalf("RunRuntimeGC: %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Action != "skipped" || !strings.Contains(res.Items[0].Detail, "disabled") {
		t.Fatalf("expected skipped disabled expired_logs item, got %+v", res.Items)
	}
	if _, statErr := os.Stat(oldLog); statErr != nil {
		t.Fatalf("expected old log to remain intact when retention <= 0, stat err: %v", statErr)
	}
}

package task

import (
	"context"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestValidateGitArgs_SubcommandAwareOptionValueAllowlist(t *testing.T) {
	pol := compileControlCLIPolicy(DefaultControlCLIPolicy())

	blocked := [][]string{
		{"log", "-m", "--output=/tmp/leak.txt", "-1"},
		{"show", "-m", "--output=/tmp/leak.txt"},
		{"diff", "-m", "--output=/tmp/leak.txt"},
		{"rebase", "-m", "--exec=id", "main"},
		{"rebase", "-S", "--exec=id", "main"},
		{"branch", "-m", "--output=/tmp/leak.txt"},
	}
	for _, args := range blocked {
		if err := pol.validateGitArgsInDir(args, ""); err == nil {
			t.Errorf("expected git %v to be blocked by mandatory denylist, got nil", args)
		}
	}

	allowed := [][]string{
		{"commit", "-m", "--output"},
		{"commit", "-am", "--git-dir"},
		{"tag", "-m", "--upload-pack"},
		{"stash", "push", "-m", "--output"},
		{"log", "--grep", "--output"},
		{"log", "-S", "--output"},
		{"merge", "-m", "--output"},
		{"branch", "--format", "--output"},
	}
	for _, args := range allowed {
		if err := pol.validateGitArgsInDir(args, ""); err != nil {
			t.Errorf("expected ergonomic git %v to be allowed, got: %v", args, err)
		}
	}
}

func TestRunRuntimeGC_SkipsDockerDanglingWhenActiveWorkloadPresent(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{})
	defer mgr.Shutdown()

	// 1. Active lifecycle lock skips docker_dangling.
	mgr.mu.Lock()
	mgr.activeLifecycle["/repo/a"] = 1
	mgr.mu.Unlock()

	res, err := mgr.RunRuntimeGC(context.Background(), []string{GCScopeDockerDangling}, false, 0)
	if err != nil {
		t.Fatalf("RunRuntimeGC (activeLifecycle): %v", err)
	}
	if res.SkippedActiveLocked != 1 || len(res.Items) != 1 || res.Items[0].Action != "skipped" {
		t.Fatalf("expected docker_dangling skipped under activeLifecycle, got %+v", res)
	}

	mgr.mu.Lock()
	delete(mgr.activeLifecycle, "/repo/a")
	mgr.activeScopedDispatch["/repo/a"] = 1
	mgr.mu.Unlock()

	// 2. Active scoped dispatch skips docker_dangling.
	res, err = mgr.RunRuntimeGC(context.Background(), []string{GCScopeDockerDangling}, false, 0)
	if err != nil {
		t.Fatalf("RunRuntimeGC (activeScopedDispatch): %v", err)
	}
	if res.SkippedActiveLocked != 1 || len(res.Items) != 1 || res.Items[0].Action != "skipped" {
		t.Fatalf("expected docker_dangling skipped under activeScopedDispatch, got %+v", res)
	}

	mgr.mu.Lock()
	delete(mgr.activeScopedDispatch, "/repo/a")
	mgr.tasks["bg-test"] = &bgTask{info: BGTaskInfo{ID: "bg-test", Status: BGStatusRunning}}
	mgr.mu.Unlock()

	// 3. Running background task skips docker_dangling.
	res, err = mgr.RunRuntimeGC(context.Background(), []string{GCScopeDockerDangling}, false, 0)
	if err != nil {
		t.Fatalf("RunRuntimeGC (running BG): %v", err)
	}
	if res.SkippedActiveLocked != 1 || len(res.Items) != 1 || res.Items[0].Action != "skipped" {
		t.Fatalf("expected docker_dangling skipped while BG task is running, got %+v", res)
	}

	mgr.mu.Lock()
	delete(mgr.tasks, "bg-test")
	mgr.mu.Unlock()
}

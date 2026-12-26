package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestForgeWorkflowListMilestones_SucceedsWhenPRGateEnabled(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	// Put a stub `gh` binary in PATH that returns a JSON milestones list.
	binDir := t.TempDir()
	fakeGH := filepath.Join(binDir, "gh")
	script := "#!/bin/sh\necho '[{\"number\":1,\"title\":\"v1.0.0\",\"state\":\"open\",\"open_issues\":2,\"closed_issues\":3}]'\n"
	if err := os.WriteFile(fakeGH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{})
	defer mgr.Shutdown()

	pol := DefaultControlCLIPolicy()
	pol.ForgeWorkflow.PRGateEnabled = true
	mgr.controlPolicy = compileControlCLIPolicy(pol)

	res, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "list_milestones",
		WorkDir: "github.com/org/repo",
		State:   "open",
		Limit:   10,
	})
	if err != nil {
		t.Fatalf("RunForgeWorkflow(list_milestones) failed with PRGateEnabled=true: %v", err)
	}
	if res.Milestones == nil || len(*res.Milestones) != 1 || (*res.Milestones)[0].Title != "v1.0.0" {
		t.Fatalf("unexpected milestones result: %+v", res)
	}
}

func TestReadContainerFile_RefusesUntrackedDevContainerWhileOtherSyncActive(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	dcDir := filepath.Join(repoRoot, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"golang:1.25"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeAuto, nil, "devcontainer")
	mgr := NewManager(guard, router, outProc, Limits{})
	defer mgr.Shutdown()

	// Simulate a concurrent direct sync command (e.g. run_python) active on the repo.
	releaseOther, err := mgr.beginSyncActivity(repoRoot)
	if err != nil {
		t.Fatalf("beginSyncActivity: %v", err)
	}
	defer releaseOther()

	_, readErr := mgr.ReadContainerFile(context.Background(), "github.com/org/repo", "/tmp/demo.png", 1024)
	if readErr == nil || !strings.Contains(readErr.Error(), "while other commands are active") {
		t.Fatalf("expected ReadContainerFile to be blocked by implicit lifecycle guard while another sync command is active, got: %v", readErr)
	}
}

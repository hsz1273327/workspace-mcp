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

func TestIsValidRepoSegmentRejectsURLMetacharacters(t *testing.T) {
	for _, bad := range []string{"repo?state=all", "repo#frag", "repo%2fbad", "repo&x=1", "repo;id"} {
		if isValidRepoSegment(bad) {
			t.Errorf("expected isValidRepoSegment(%q) to return false", bad)
		}
	}
	for _, good := range []string{"workspace-mcp", "repo_1.0", "MyRepo"} {
		if !isValidRepoSegment(good) {
			t.Errorf("expected isValidRepoSegment(%q) to return true", good)
		}
	}
}

func TestForgeWorkflowMilestonesEscapesOwnerRepoInGitHubAPI(t *testing.T) {
	wsRoot := t.TempDir()
	weirdProj := "github.com/owner/repo?state=closed"
	repoDir := filepath.Join(wsRoot, "github.com", "owner", "repo?state=closed")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	stateDir := t.TempDir()
	binDir := t.TempDir()
	ghLog := filepath.Join(stateDir, "gh.log")
	ghScript := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + ghLog + `"
if [ "$1" = "api" ]; then
  echo '[{"number":1,"title":"v1.0","state":"open","open_issues":0,"closed_issues":0}]'
  exit 0
fi
exit 1
`
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{weirdProj}))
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
		ControlCLI:         DefaultControlCLIPolicy(),
	})

	ctx := context.Background()
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "create_milestone",
		WorkDir:     weirdProj,
		Title:       "v1.0",
		Description: "Release milestone",
	}); err != nil {
		t.Fatalf("create_milestone failed: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_milestones",
		WorkDir: weirdProj,
		State:   "open",
	}); err != nil {
		t.Fatalf("list_milestones failed: %v", err)
	}

	logged, err := os.ReadFile(ghLog)
	if err != nil {
		t.Fatal(err)
	}
	out := string(logged)
	if !strings.Contains(out, "repos/owner/repo%3Fstate=closed/milestones") {
		t.Fatalf("expected escaped repo segment in gh api args, got:\n%s", out)
	}
}

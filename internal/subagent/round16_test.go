package subagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestPrepareCommandDirectReviewDisallowsRepoExec(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Landlock direct review spec is Linux-specific")
	}
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(t.TempDir(), "fake-pi")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         fakeBin,
		DefaultTimeout: config.Duration{Duration: 30 * time.Second},
		MaxTimeout:     config.Duration{Duration: 60 * time.Second},
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	prep, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoRoot,
		Prompt:  "review",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	if prep.Release != nil {
		defer prep.Release()
	}

	var specJSON string
	for _, kv := range prep.Cmd.Env {
		if strings.HasPrefix(kv, "_WORKSPACE_MCP_LANDLOCK_SPEC=") {
			specJSON = strings.TrimPrefix(kv, "_WORKSPACE_MCP_LANDLOCK_SPEC=")
			break
		}
	}
	if specJSON == "" {
		t.Fatal("expected _WORKSPACE_MCP_LANDLOCK_SPEC in direct review command env")
	}
	var spec struct {
		ROPaths     []string `json:"ro_paths"`
		ROExecPaths []string `json:"ro_exec_paths"`
		AllowRWExec bool     `json:"allow_rw_exec"`
	}
	if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
		t.Fatalf("unmarshal landlock spec: %v", err)
	}
	if spec.AllowRWExec {
		t.Fatalf("expected allow_rw_exec=false in direct review Landlock spec, got: %s", specJSON)
	}
	realRepo, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		realRepo = repoRoot
	}
	if slices.Contains(spec.ROExecPaths, realRepo) || slices.Contains(spec.ROExecPaths, repoRoot) {
		t.Fatalf("expected repoRoot %q NOT in ro_exec_paths, got: %v", realRepo, spec.ROExecPaths)
	}
	if !slices.Contains(spec.ROPaths, realRepo) && !slices.Contains(spec.ROPaths, repoRoot) {
		t.Fatalf("expected repoRoot %q in ro_paths (no-exec), got: %v", realRepo, spec.ROPaths)
	}
}

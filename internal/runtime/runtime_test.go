package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRouterSelectionAndCommandPreparation(t *testing.T) {
	root := t.TempDir()
	projWithDC := filepath.Join(root, "with-dc")
	projPlain := filepath.Join(root, "plain")

	if err := os.MkdirAll(filepath.Join(projWithDC, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projWithDC, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projPlain, 0o755); err != nil {
		t.Fatal(err)
	}

	router := NewRouter(ModeAuto, map[string]Mode{
		"forced-direct": ModeDirect,
	}, "devcontainer")

	execDC := router.Resolve("with-dc", projWithDC)
	if execDC.Mode() != ModeDevContainer {
		t.Fatalf("expected devcontainer mode for project with .devcontainer, got %q", execDC.Mode())
	}

	execPlain := router.Resolve("plain", projPlain)
	if execPlain.Mode() != ModeDirect {
		t.Fatalf("expected direct mode for plain project, got %q", execPlain.Mode())
	}

	execOverride := router.Resolve("forced-direct", projWithDC)
	if execOverride.Mode() != ModeDirect {
		t.Fatalf("expected project override to force direct mode, got %q", execOverride.Mode())
	}

	cmd, err := execDC.PrepareCommand(context.Background(), CommandSpec{
		ProjectName: "with-dc",
		WorkDir:     projWithDC,
		Command:     "go",
		Args:        []string{"test", "./..."},
	})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	if len(cmd.Args) < 6 || cmd.Args[1] != "exec" || cmd.Args[2] != "--workspace-folder" || cmd.Args[3] != projWithDC || cmd.Args[4] != "go" {
		t.Errorf("unexpected devcontainer command args: %v", cmd.Args)
	}
}

func TestDevContainerReclaimIdle(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	execDC := NewDevContainerExecutor("devcontainer")
	execDC.nowFn = func() time.Time { return now }

	var stopped []string
	execDC.stopFn = func(_ context.Context, workDir string) error {
		stopped = append(stopped, workDir)
		return nil
	}

	execDC.Touch("/workspaces/old")
	now = now.Add(90 * time.Minute)
	execDC.Touch("/workspaces/recent")
	now = now.Add(45 * time.Minute)

	reclaimed := execDC.ReclaimIdle(context.Background(), 2*time.Hour)
	if len(reclaimed) != 1 || reclaimed[0] != "/workspaces/old" {
		t.Fatalf("expected only /workspaces/old reclaimed, got %v", reclaimed)
	}
	if len(stopped) != 1 || stopped[0] != "/workspaces/old" {
		t.Fatalf("expected stopFn called for /workspaces/old, got %v", stopped)
	}
	if _, ok := execDC.LastUsed("/workspaces/old"); ok {
		t.Error("expected reclaimed workspace to be evicted from lastUsed")
	}
	if _, ok := execDC.LastUsed("/workspaces/recent"); !ok {
		t.Error("expected recent workspace to remain tracked")
	}
}

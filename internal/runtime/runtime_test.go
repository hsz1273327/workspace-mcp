package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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

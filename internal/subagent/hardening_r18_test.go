package subagent

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestMain(m *testing.M) {
	if security.MaybeRunLandlockHelper() {
		return
	}
	os.Exit(m.Run())
}

func TestDirectModeReview_LandlockConfinesToReadOnlyWorkDir_R18(t *testing.T) {
	if goruntime.GOOS != "linux" || security.LandlockABIVersion() <= 0 {
		t.Skip("Linux Landlock not available in this test environment")
	}

	wsRoot := t.TempDir()
	targetRepo := filepath.Join(wsRoot, "github.com", "org", "target")
	siblingRepo := filepath.Join(wsRoot, "github.com", "org", "sibling-secret")
	if err := os.MkdirAll(targetRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetRepo, "ok.txt"), []byte("TARGET_OK"), 0o644); err != nil {
		t.Fatal(err)
	}
	siblingSecret := filepath.Join(siblingRepo, "secret.txt")
	if err := os.WriteFile(siblingSecret, []byte("SIBLING_TOP_SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Fake pi binary attempts to read target (allowed), read sibling (must fail), and write target (must fail).
	fakePi := filepath.Join(t.TempDir(), "fake-pi")
	script := "#!/bin/sh\n" +
		"cat \"" + filepath.Join(targetRepo, "ok.txt") + "\"\n" +
		"echo ''\n" +
		"if cat \"" + siblingSecret + "\" 2>/dev/null; then echo 'LEAKED_SIBLING'; else echo 'BLOCKED_SIBLING'; fi\n" +
		"if touch \"" + filepath.Join(targetRepo, "pwn.txt") + "\" 2>/dev/null; then echo 'WROTE_TARGET'; else echo 'BLOCKED_WRITE'; fi\n"
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	eng := &Engine{
		cfg:           config.SubagentConfig{Enabled: true, Runtime: "direct", Binary: fakePi},
		runtime:       "direct",
		binary:        fakePi,
		workspaceRoot: wsRoot,
		output:        security.NewOutputProcessor(t.TempDir(), 4096, nil),
	}

	pc, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: targetRepo,
		Prompt:  "review",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	defer pc.Release()

	out, err := pc.Cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("direct review cmd failed: %v\noutput:\n%s", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "TARGET_OK") {
		t.Fatalf("expected target repo read to succeed, got:\n%s", text)
	}
	if strings.Contains(text, "SIBLING_TOP_SECRET") || strings.Contains(text, "LEAKED_SIBLING") {
		t.Fatalf("direct review escaped workDir and read sibling secret:\n%s", text)
	}
	if !strings.Contains(text, "BLOCKED_SIBLING") || !strings.Contains(text, "BLOCKED_WRITE") {
		t.Fatalf("expected both sibling read and target write to be blocked by Landlock, got:\n%s", text)
	}
}

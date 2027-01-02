package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func setupPRReadyTestManager(t *testing.T, ghExit, teaExit string) (*Manager, string, string, string, string) {
	t.Helper()
	binDir := t.TempDir()
	ghLog := filepath.Join(binDir, "gh.args")
	teaLog := filepath.Join(binDir, "tea.args")
	ghScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + shellSingleQuote(ghLog) + "\necho \"marked ready\"\nexit " + ghExit + "\n"
	teaScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + shellSingleQuote(teaLog) + "\necho \"marked ready\"\nexit " + teaExit + "\n"
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "tea"), []byte(teaScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := t.TempDir()
	ghProj := "github.com/org/demo"
	giteaProj := "gitea.example.com/org/demo"
	for _, proj := range []string{ghProj, giteaProj} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(proj)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{ghProj, giteaProj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 8192, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	t.Cleanup(mgr.Shutdown)
	return mgr, ghProj, giteaProj, ghLog, teaLog
}

func TestForgeWorkflowPRReadyGitHubAndGitea(t *testing.T) {
	mgr, ghProj, giteaProj, ghLog, teaLog := setupPRReadyTestManager(t, "0", "0")
	ctx := context.Background()

	ghRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_ready",
		WorkDir:  ghProj,
		PRNumber: 339,
	})
	if err != nil {
		t.Fatalf("GitHub pr_ready failed: %v", err)
	}
	if ghRes.Action != "pr_ready" || ghRes.Platform != ForgePlatformGitHub || ghRes.PRNumber != 339 {
		t.Fatalf("unexpected GitHub pr_ready result: %+v", ghRes)
	}
	ghArgs, err := os.ReadFile(ghLog)
	if err != nil {
		t.Fatalf("read ghLog: %v", err)
	}
	if got := strings.TrimSpace(string(ghArgs)); got != "pr ready 339 --repo org/demo" {
		t.Fatalf("unexpected gh args: got %q, want %q", got, "pr ready 339 --repo org/demo")
	}

	teaRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_ready",
		WorkDir:  giteaProj,
		PRNumber: 42,
	})
	if err != nil {
		t.Fatalf("Gitea pr_ready failed: %v", err)
	}
	if teaRes.Action != "pr_ready" || teaRes.Platform != ForgePlatformGitea || teaRes.PRNumber != 42 {
		t.Fatalf("unexpected Gitea pr_ready result: %+v", teaRes)
	}
	teaArgs, err := os.ReadFile(teaLog)
	if err != nil {
		t.Fatalf("read teaLog: %v", err)
	}
	if got := strings.TrimSpace(string(teaArgs)); got != "pulls edit --repo org/demo --ready 42" {
		t.Fatalf("unexpected tea args: got %q, want %q", got, "pulls edit --repo org/demo --ready 42")
	}
}

func TestForgeWorkflowPRReadyValidationAndFailure(t *testing.T) {
	mgr, ghProj, giteaProj, _, _ := setupPRReadyTestManager(t, "1", "1")
	ctx := context.Background()

	for _, bad := range []int{0, -5} {
		if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
			Action:   "pr_ready",
			WorkDir:  ghProj,
			PRNumber: bad,
		}); err == nil || !strings.Contains(err.Error(), "positive pr_number") {
			t.Fatalf("expected positive pr_number error for %d, got: %v", bad, err)
		}
	}

	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "pr_ready", WorkDir: ghProj, PRNumber: 7}); err == nil || !strings.Contains(err.Error(), "gh pr_ready #7 failed (exit 1)") {
		t.Fatalf("expected gh pr_ready failure error, got: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "pr_ready", WorkDir: giteaProj, PRNumber: 8}); err == nil || !strings.Contains(err.Error(), "tea pr_ready #8 failed (exit 1)") {
		t.Fatalf("expected tea pr_ready failure error, got: %v", err)
	}
}

func TestForgeWorkflowPRReadyTeaCLIContract(t *testing.T) {
	teaPath, err := exec.LookPath("tea")
	if err != nil {
		t.Skip("tea CLI not installed in PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, teaPath, "pulls", "edit", "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("tea pulls edit --help failed: %v\n%s", err, string(out))
	}
	readyFlagPattern := regexp.MustCompile(`(?m)^\s*(?:-[A-Za-z],\s*)?--ready(?:\s|$)`)
	if !readyFlagPattern.Match(out) {
		t.Fatalf("tea pulls edit --help does not declare boolean --ready flag:\n%s", string(out))
	}
}

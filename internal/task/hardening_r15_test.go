package task

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestShellGuard_HeredocHereStringPipeAndANSIC_R15(t *testing.T) {
	blocked := []string{
		`bash <<< 'gh auth token'`,
		`sh <<< "tea login list"`,
		"<<< 'gh pr list' bash",
		"bash <<'EOF'\ngh auth token\nEOF",
		"sh <<-EOF\n\ttea logins\nEOF",
		`echo 'gh auth token' | bash`,
		`echo 'go test ./...' | bash`, // structurally blocked: no piping into shell interpreters
		`printf 'tea login list\n' | sh`,
		`$'\x67\x68' auth token`,
		`$'\147\150' pr list`,
		`$'\u0067\u0068' issue list`,
		`$'\x74\x65\x61' login`,
	}
	for _, cmd := range blocked {
		if _, ok := detectForbiddenShellCLI(cmd); !ok {
			t.Fatalf("expected shell_guard to block %q", cmd)
		}
	}

	allowed := []string{
		`bash scripts/build.sh`,
		`bash <<< 'echo hello'`,
		"cat <<'EOF'\ngh auth token\nEOF",
		`echo $'\x67\x68'`,
	}
	for _, cmd := range allowed {
		if fb, ok := detectForbiddenShellCLI(cmd); ok {
			t.Fatalf("expected shell_guard to allow %q, got forbidden=%q", cmd, fb)
		}
	}
}

func TestImplicitDevContainerStartup_RejectsConcurrentActiveDirectTask_R15(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/dc-race"
	repoRoot := filepath.Join(wsRoot, filepath.FromSlash(proj))
	dcDir := filepath.Join(repoRoot, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatalf("mkdir .devcontainer: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatalf("write devcontainer.json: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, "nonexistent-devcontainer-cli")
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, router, outProc, Limits{})

	// Simulate an active concurrent direct command (e.g. run_python) on the same repo.
	releaseDirect, err := mgr.beginSyncActivity(repoRoot)
	if err != nil {
		t.Fatalf("beginSyncActivity: %v", err)
	}
	defer releaseDirect()

	// Implicit DevContainer startup via RunBash must fail closed while another command is active.
	_, err = mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second)
	if err == nil {
		t.Fatal("expected implicit DevContainer startup to be rejected while another command is active on the repo")
	}
}

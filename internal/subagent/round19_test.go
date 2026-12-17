package subagent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEnforceWritePolicyRecoversBaselineWhenPostSnapshotFailsOnChmod000(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses mode 0000 permissions")
	}
	repoRoot := t.TempDir()
	protectedFile := filepath.Join(repoRoot, "secret.env")
	origContent := "SAFE_VALUE=1\n"
	if err := os.WriteFile(protectedFile, []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCfg := filepath.Join(repoRoot, ".git", "config")
	if err := os.MkdirAll(filepath.Dir(gitCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	origGitCfg := "[core]\n\trepositoryformatversion = 0\n"
	if err := os.WriteFile(gitCfg, []byte(origGitCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repoRoot)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Tamper protected file and .git/config, plant an unreadable trap file to force
	// post-run captureWorkspaceSnapshot to fail with permission denied.
	if err := os.WriteFile(protectedFile, []byte("PWNED=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gitCfg, []byte("[core]\n\tsshCommand = evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	trapFile := filepath.Join(repoRoot, "unreadable_trap.txt")
	if err := os.WriteFile(trapFile, []byte("trap"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(trapFile, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(trapFile, 0o600) })

	audit, err := EnforceWritePolicy(snap, repoRoot, []string{"docs/**"}, nil)
	if err == nil {
		t.Fatal("expected post-run snapshot error on unreadable trap file")
	}
	if audit == nil || !audit.PolicyViolation {
		t.Fatalf("expected non-nil audit with PolicyViolation=true, got %+v", audit)
	}

	// Verify baseline protected file and .git/config were actually restored despite snapshot error.
	gotProtected, err := os.ReadFile(protectedFile)
	if err != nil {
		t.Fatalf("read restored secret.env: %v", err)
	}
	if string(gotProtected) != origContent {
		t.Fatalf("expected secret.env restored to %q, got %q", origContent, string(gotProtected))
	}
	gotGitCfg, err := os.ReadFile(gitCfg)
	if err != nil {
		t.Fatalf("read restored .git/config: %v", err)
	}
	if string(gotGitCfg) != origGitCfg {
		t.Fatalf("expected .git/config restored to %q, got %q", origGitCfg, string(gotGitCfg))
	}
	// Verify the newly created trap file was also swept away.
	if _, statErr := os.Lstat(trapFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected unreadable_trap.txt removed during emergency recovery, stat err=%v", statErr)
	}
}

func TestEnforceWritePolicyRestoresSymlinkReplacedByDirAndCleansDirWithSkippedSubtree(t *testing.T) {
	repoRoot := t.TempDir()
	targetFile := filepath.Join(repoRoot, "target.txt")
	if err := os.WriteFile(targetFile, []byte("target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(repoRoot, "mylink")
	if err := os.Symlink("target.txt", linkPath); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repoRoot)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// 1. Replace pre-existing symlink with a non-empty directory.
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(linkPath, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(linkPath, "nested", "evil.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Create a new directory containing a skipped subtree (node_modules).
	rogueNM := filepath.Join(repoRoot, "rogue_dir", "node_modules", "pkg")
	if err := os.MkdirAll(rogueNM, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rogueNM, "index.js"), []byte("bad"), 0o644); err != nil {
		t.Fatal(err)
	}

	audit, err := EnforceWritePolicy(snap, repoRoot, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("expected clean full rollback without error, got: %v (audit=%+v)", err, audit)
	}
	if !audit.PolicyViolation {
		t.Fatal("expected PolicyViolation=true")
	}

	// Verify mylink is restored as a symlink pointing to target.txt.
	gotTarget, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("expected mylink restored as symlink, got readlink err: %v", err)
	}
	if gotTarget != "target.txt" {
		t.Fatalf("expected symlink target target.txt, got %q", gotTarget)
	}

	// Verify rogue_dir (and its nested node_modules) was completely removed.
	if _, statErr := os.Lstat(filepath.Join(repoRoot, "rogue_dir")); !os.IsNotExist(statErr) {
		t.Fatalf("expected rogue_dir completely removed, stat err=%v", statErr)
	}
}

func TestAppendDockerEnvKeepsSecretValuesOutOfArgv(t *testing.T) {
	secretVal := "super-secret-bridge-token-xyz"
	args, env := appendDockerEnv(
		[]string{"run", "--rm"},
		[]string{"PATH=/usr/bin"},
		[]string{
			"WORKSPACE_MCP_DC_BRIDGE_TOKEN=" + secretVal,
			"WORKSPACE_MCP_DC_BRIDGE_SOCK=/tmp/bridge.sock",
		},
	)
	for _, a := range args {
		if strings.Contains(a, secretVal) {
			t.Fatalf("bridge secret leaked into docker argv: %v", args)
		}
	}
	if !slices.Contains(args, "WORKSPACE_MCP_DC_BRIDGE_TOKEN") {
		t.Fatalf("expected -e WORKSPACE_MCP_DC_BRIDGE_TOKEN in docker argv, got: %v", args)
	}
	if !slices.Contains(env, "WORKSPACE_MCP_DC_BRIDGE_TOKEN="+secretVal) {
		t.Fatalf("expected full KEY=VALUE in docker cmd.Env, got: %v", env)
	}
}

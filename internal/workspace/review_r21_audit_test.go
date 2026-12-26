package workspace

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func setupWorkspaceSwapFixture(t *testing.T) (*Service, string, string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink TOCTOU test")
	}
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "host_secret.txt"), []byte("HOST_SECRET_LEAK_R21\n"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	subDir := filepath.Join(root, "github.com", "org", "repo", "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "ok.txt"), []byte("safe content\n"), 0o644); err != nil {
		t.Fatalf("write ok.txt: %v", err)
	}
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	return NewService(guard), subDir, outside, "github.com/org/repo/sub"
}

func swapDirWithSymlink(t *testing.T, targetDir, symlinkDest string) {
	t.Helper()
	if err := os.RemoveAll(targetDir); err != nil {
		t.Fatalf("remove targetDir: %v", err)
	}
	if err := os.Symlink(symlinkDest, targetDir); err != nil {
		t.Fatalf("symlink swap: %v", err)
	}
}

func TestListDir_RejectsSymlinkSwapAfterResolveDir_R21(t *testing.T) {
	svc, subDir, outside, relTarget := setupWorkspaceSwapFixture(t)
	origHook := afterResolveDirHook
	afterResolveDirHook = func() {
		swapDirWithSymlink(t, subDir, outside)
	}
	t.Cleanup(func() { afterResolveDirHook = origHook })

	res, err := svc.ListDir(relTarget, 2, true, 50)
	if err == nil {
		t.Fatalf("expected ListDir to reject symlink-swapped directory, got entries=%+v", res.Entries)
	}
}

func TestSearchCode_RejectsSymlinkSwapAfterResolveDir_R21(t *testing.T) {
	svc, subDir, outside, relTarget := setupWorkspaceSwapFixture(t)
	origHook := afterResolveDirHook
	afterResolveDirHook = func() {
		swapDirWithSymlink(t, subDir, outside)
	}
	t.Cleanup(func() { afterResolveDirHook = origHook })

	matches, err := svc.SearchCodeContext(context.Background(), relTarget, "HOST_SECRET_LEAK_R21", 20)
	if err == nil {
		t.Fatalf("expected SearchCodeContext to reject symlink-swapped directory, got matches=%+v", matches)
	}
	for _, m := range matches {
		if strings.Contains(m.Text, "HOST_SECRET_LEAK_R21") {
			t.Fatalf("leaked outside secret via SearchCodeContext: %+v", m)
		}
	}
}

func initGitRepoForTest(t *testing.T, dir, filename string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	run("init")
	if err := os.WriteFile(filepath.Join(dir, filename), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", filename, err)
	}
}

func TestGitStatus_RejectsSymlinkSwapTOCTOU_R21(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink TOCTOU test")
	}

	t.Run("swap after ResolveDir before pin", func(t *testing.T) {
		root := t.TempDir()
		outsideRepo := filepath.Join(t.TempDir(), "outside-repo")
		initGitRepoForTest(t, outsideRepo, "outside_secret.txt")
		repoDir := filepath.Join(root, "github.com", "org", "repo")
		initGitRepoForTest(t, repoDir, "inside.txt")

		guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
		if err != nil {
			t.Fatalf("NewPathGuard: %v", err)
		}
		svc := NewService(guard)
		origHook := afterResolveDirHook
		afterResolveDirHook = func() { swapDirWithSymlink(t, repoDir, outsideRepo) }
		t.Cleanup(func() { afterResolveDirHook = origHook })

		if res, err := svc.GitStatus(context.Background(), "github.com/org/repo"); err == nil {
			t.Fatalf("expected GitStatus error on symlink swap before pin, got %+v", res)
		}
	})

	t.Run("swap after pin before git exec", func(t *testing.T) {
		root := t.TempDir()
		outsideRepo := filepath.Join(t.TempDir(), "outside-repo")
		initGitRepoForTest(t, outsideRepo, "outside_secret.txt")
		repoDir := filepath.Join(root, "github.com", "org", "repo")
		initGitRepoForTest(t, repoDir, "inside.txt")

		guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
		if err != nil {
			t.Fatalf("NewPathGuard: %v", err)
		}
		svc := NewService(guard)
		origHook := beforeGitStatusExecHook
		beforeGitStatusExecHook = func() { swapDirWithSymlink(t, repoDir, outsideRepo) }
		t.Cleanup(func() { beforeGitStatusExecHook = origHook })

		if res, err := svc.GitStatus(context.Background(), "github.com/org/repo"); err == nil {
			t.Fatalf("expected GitStatus error on symlink swap before exec, got %+v", res)
		}
	})
}

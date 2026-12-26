package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestExportAsset_RejectsSymlinkedParentResolvingToHiddenOrGit(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/assets-r5"
	repoDir := filepath.Join(root, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "report.txt"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}

	outboxDir := t.TempDir()
	for _, tc := range []struct {
		name       string
		targetDir  string
		symlinkDir string
	}{
		{name: "hidden parent target", targetDir: ".hidden", symlinkDir: "reports"},
		{name: "git metadata parent target", targetDir: ".git", symlinkDir: "exports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.MkdirAll(filepath.Join(outboxDir, tc.targetDir), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outboxDir, tc.targetDir), filepath.Join(outboxDir, tc.symlinkDir)); err != nil {
				t.Skipf("symlink creation unsupported: %v", err)
			}
			guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{proj}))
			if err != nil {
				t.Fatal(err)
			}
			svc := NewService(guard)
			if _, err := svc.ExportAsset(outboxDir, proj+"/report.txt", tc.symlinkDir+"/out.txt", 1024*1024, true); err == nil || !strings.Contains(err.Error(), "hidden or .git") {
				t.Fatalf("expected ExportAsset to reject symlinked parent to %s, got: %v", tc.targetDir, err)
			}
			if _, err := os.Stat(filepath.Join(outboxDir, tc.targetDir, "out.txt")); !os.IsNotExist(err) {
				t.Fatalf("expected %s/out.txt not to be created, stat err=%v", tc.targetDir, err)
			}
		})
	}
}

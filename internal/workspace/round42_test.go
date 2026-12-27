package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestApplyPatchRejectsCaseInsensitiveDuplicatePaths(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	patch := strings.Join([]string{
		"diff --git a/Foo.go b/Foo.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/Foo.go",
		"@@ -0,0 +1,1 @@",
		"+package demo",
		"diff --git a/foo.go b/foo.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/foo.go",
		"@@ -0,0 +1,1 @@",
		"+package demo",
		"",
	}, "\n")

	if _, err := svc.ApplyPatch("github.com/acme/demo", patch, false); err == nil {
		t.Fatal("expected ApplyPatch to reject case-colliding duplicate paths Foo.go and foo.go")
	} else if !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("expected duplicate target error, got: %v", err)
	}
}

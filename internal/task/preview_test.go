package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func newTestManagerWithDevContainerReadFile(t *testing.T) (*Manager, string, string) {
	t.Helper()
	root := t.TempDir()
	proj := "github.com/org/demo"
	repoDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeBin := t.TempDir()
	fakeDocker := filepath.Join(fakeBin, "docker")
	if err := os.WriteFile(fakeDocker, []byte("#!/bin/sh\nif [ \"$1\" = \"ps\" ]; then echo fake-container-id; exit 0; fi\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeDevContainer := filepath.Join(fakeBin, "fake-devcontainer")
	script := `#!/bin/sh
for last do :; done
case "$last" in
  *missing*) echo "file not found or not a regular file" >&2; exit 2 ;;
  *big*) printf '0123456789ABCDEFGHIJ'; exit 0 ;;
  *) printf 'container-file-data'; exit 0 ;;
esac
`
	if err := os.WriteFile(fakeDevContainer, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin)

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, fakeDevContainer)
	output := security.NewOutputProcessor("", 4096, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)
	return mgr, proj, root
}

func TestManagerReadContainerFile(t *testing.T) {
	mgr, proj, root := newTestManagerWithDevContainerReadFile(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	data, err := mgr.ReadContainerFile(ctx, proj, "/tmp/demo.txt", 1024)
	if err != nil {
		t.Fatalf("ReadContainerFile normal read failed: %v", err)
	}
	if string(data) != "container-file-data" {
		t.Fatalf("unexpected container file data: %q", string(data))
	}

	if _, err := mgr.ReadContainerFile(ctx, proj, "/tmp/missing.txt", 1024); err == nil || !strings.Contains(err.Error(), "file not found") {
		t.Fatalf("expected nonexistent container file error, got %v", err)
	}
	if _, err := mgr.ReadContainerFile(ctx, proj, "/tmp/big.bin", 8); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("expected size cap error, got %v", err)
	}
	if _, err := mgr.ReadContainerFile(ctx, root, "/tmp/demo.txt", 1024); err == nil || !strings.Contains(err.Error(), "repository directory") {
		t.Fatalf("expected non-repository work_dir rejection, got %v", err)
	}
}

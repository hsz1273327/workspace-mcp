package task

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDockerEntrypointScriptPassThrough(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell entrypoint test is Linux/macOS only")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	scriptPath := filepath.Join("..", "..", "scripts", "docker-entrypoint.sh")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("missing docker-entrypoint.sh: %v", err)
	}

	// Syntax check with sh -n.
	if out, err := exec.Command(shPath, "-n", scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("sh -n docker-entrypoint.sh failed: %v\n%s", err, out)
	}

	// Normal pass-through execution under current resolved UID/GID.
	cmd := exec.Command(shPath, scriptPath, "printf", "entrypoint-ok")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker-entrypoint.sh pass-through failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "entrypoint-ok" {
		t.Fatalf("unexpected entrypoint output: %q", string(out))
	}
}

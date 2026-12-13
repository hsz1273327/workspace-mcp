//go:build linux

package security

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if MaybeRunLandlockHelper() {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestPrepareLandlockPythonEnforcesIsolationAndSupportsOptOut(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available in PATH")
	}
	if LandlockABIVersion() < 1 {
		t.Skip("Linux kernel does not support Landlock LSM")
	}

	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	siblingDir := filepath.Join(root, "sibling-secret")
	tempDir := filepath.Join(root, "py-tmp")
	for _, d := range []string{repoDir, siblingDir, tempDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	siblingSecret := filepath.Join(siblingDir, "secret.txt")
	if err := os.WriteFile(siblingSecret, []byte("TOP_SECRET_VALUE"), 0o600); err != nil {
		t.Fatal(err)
	}
	parentEnvPath := fmt.Sprintf("/proc/%d/environ", os.Getpid())

	// 1. Default Landlock mode: repo + TMPDIR read/write works, sibling secret & parent /proc/<pid>/environ are blocked.
	script := fmt.Sprintf(`
import os, pathlib, tempfile

# Repo write/read must succeed
p = pathlib.Path("hello.txt")
p.write_text("ok-repo", encoding="utf-8")
assert p.read_text(encoding="utf-8") == "ok-repo"

# Writing to /dev/null with O_TRUNC ("w") must succeed on Landlock ABI >= 3
with open(os.devnull, "w") as dn:
    dn.write("discard")

# Ephemeral TMPDIR write/read must succeed
with tempfile.NamedTemporaryFile("w+", delete=True) as tf:
    tf.write("ok-tmp")
    tf.flush()
    tf.seek(0)
    assert tf.read() == "ok-tmp"

# Sibling repo secret must be blocked with PermissionError
try:
    open(%q, "r").read()
    raise SystemExit("FAIL: sibling secret was readable")
except PermissionError:
    pass

# Parent process /proc/<pid>/environ must be blocked with PermissionError
try:
    open(%q, "rb").read()
    raise SystemExit("FAIL: parent proc environ was readable")
except PermissionError:
    pass

# Executing /bin/sh outside allowlisted python3 binary must be blocked with PermissionError
import subprocess
try:
    subprocess.run(["/bin/sh", "-c", "echo pwn"], check=True)
    raise SystemExit("FAIL: /bin/sh execution was allowed")
except PermissionError:
    pass

# Internal spec env var must be stripped
assert "_WORKSPACE_MCP_LANDLOCK_SPEC" not in os.environ

print("LANDLOCK_VERIFIED")
`, siblingSecret, parentEnvPath)

	cmd, err := PrepareLandlockPython(context.Background(), LandlockPythonRequest{
		Config:   PythonSandboxConfig{Mode: PythonSandboxLandlock},
		RepoRoot: repoDir,
		WorkDir:  repoDir,
		TempDir:  tempDir,
		Script:   script,
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockPython failed: %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxed python failed: %v\noutput: %s", err, string(out))
	}
	if !strings.Contains(string(out), "LANDLOCK_VERIFIED") {
		t.Fatalf("unexpected output: %s", string(out))
	}

	// 2. Explicit opt-out (Mode: "off") bypasses Landlock and can read siblingSecret.
	optOutScript := fmt.Sprintf(`print(open(%q, "r").read())`, siblingSecret)
	cmdOff, err := PrepareLandlockPython(context.Background(), LandlockPythonRequest{
		Config:   PythonSandboxConfig{Mode: PythonSandboxOff},
		RepoRoot: repoDir,
		WorkDir:  repoDir,
		TempDir:  tempDir,
		Script:   optOutScript,
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockPython(off) failed: %v", err)
	}
	outOff, err := cmdOff.CombinedOutput()
	if err != nil {
		t.Fatalf("unsandboxed python failed: %v\noutput: %s", err, string(outOff))
	}
	if !strings.Contains(string(outOff), "TOP_SECRET_VALUE") {
		t.Fatalf("expected opt-out mode to read sibling secret, got: %s", string(outOff))
	}

	// 3. ExtraROPaths explicitly grants read-only access to a configured path.
	cmdExtra, err := PrepareLandlockPython(context.Background(), LandlockPythonRequest{
		Config: PythonSandboxConfig{
			Mode:         PythonSandboxLandlock,
			ExtraROPaths: []string{siblingDir},
		},
		RepoRoot: repoDir,
		WorkDir:  repoDir,
		TempDir:  tempDir,
		Script:   optOutScript,
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockPython(extra RO) failed: %v", err)
	}
	outExtra, err := cmdExtra.CombinedOutput()
	if err != nil {
		t.Fatalf("extra RO python failed: %v\noutput: %s", err, string(outExtra))
	}
	if !strings.Contains(string(outExtra), "TOP_SECRET_VALUE") {
		t.Fatalf("expected extra RO path to be readable, got: %s", string(outExtra))
	}
}


func TestPrepareLandlockCommandBashBlocksOutsideSecretsAndAllowsRepo(t *testing.T) {
	if LandlockABIVersion() < 1 {
		t.Skip("Linux Landlock LSM is not supported on this kernel")
	}

	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	siblingDir := filepath.Join(root, "sibling")
	tempDir := filepath.Join(root, "tmp")
	for _, d := range []string{repoDir, siblingDir, tempDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello-bash"), 0o644); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(siblingDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET_BASH"), 0o600); err != nil {
		t.Fatal(err)
	}

	script := fmt.Sprintf(`set -euo pipefail
cat hello.txt
echo "ok" > out.txt
echo "tmp" > "$TMPDIR/scratch.txt"
cat <<'EOF' > ./helper.sh
#!/usr/bin/env bash
echo "REPO_EXEC_OK"
EOF
chmod +x ./helper.sh
./helper.sh
cat <<'EOF' > "$TMPDIR/tmp_exec.sh"
#!/usr/bin/env bash
echo "TMP_EXEC_OK"
EOF
chmod +x "$TMPDIR/tmp_exec.sh"
"$TMPDIR/tmp_exec.sh"
if cat %q >/dev/null 2>&1; then
  echo "LEAKED"
  exit 1
fi
echo "BASH_SANDBOX_OK"
`, secretFile)

	cmd, err := PrepareLandlockCommand(context.Background(), LandlockCommandRequest{
		Config:   PythonSandboxConfig{Mode: PythonSandboxLandlock},
		RepoRoot: repoDir,
		WorkDir:  repoDir,
		TempDir:  tempDir,
		Command:  "bash",
		Args:     []string{"-c", script},
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockCommand(bash) failed: %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxed bash failed: %v\noutput: %s", err, string(out))
	}
	if !strings.Contains(string(out), "hello-bash") ||
		!strings.Contains(string(out), "REPO_EXEC_OK") ||
		!strings.Contains(string(out), "TMP_EXEC_OK") ||
		!strings.Contains(string(out), "BASH_SANDBOX_OK") {
		t.Fatalf("unexpected sandboxed bash output: %s", string(out))
	}
}

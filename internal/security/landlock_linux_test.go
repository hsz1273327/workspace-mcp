//go:build linux

package security

import (
	"context"
	"fmt"
	"net"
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
		Config:   SandboxConfig{Mode: SandboxLandlock},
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
		Config:   SandboxConfig{Mode: SandboxOff},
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
		Config: SandboxConfig{
			Mode:         SandboxLandlock,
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
		Config:   SandboxConfig{Mode: SandboxLandlock},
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

func TestBuildLandlockRulesetAttrByABI(t *testing.T) {
	cases := []struct {
		name       string
		abi        int
		blockTCP   bool
		wantSize   uintptr
		wantNet    uint64
		wantScoped uint64
	}{
		{name: "abi1-default", abi: 1, blockTCP: false, wantSize: 8, wantNet: 0, wantScoped: 0},
		{name: "abi3-blocktcp-ignored", abi: 3, blockTCP: true, wantSize: 8, wantNet: 0, wantScoped: 0},
		{name: "abi4-default", abi: 4, blockTCP: false, wantSize: 16, wantNet: 0, wantScoped: 0},
		{name: "abi4-blocktcp", abi: 4, blockTCP: true, wantSize: 16, wantNet: landlockAccessNetConnectTCP, wantScoped: 0},
		{name: "abi5-blocktcp", abi: 5, blockTCP: true, wantSize: 16, wantNet: landlockAccessNetConnectTCP, wantScoped: 0},
		{name: "abi6-default-auto-scope", abi: 6, blockTCP: false, wantSize: 24, wantNet: 0, wantScoped: landlockScopeAbstractUnixSocket | landlockScopeSignal},
		{name: "abi6-blocktcp-and-scope", abi: 6, blockTCP: true, wantSize: 24, wantNet: landlockAccessNetConnectTCP, wantScoped: landlockScopeAbstractUnixSocket | landlockScopeSignal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attr, size := buildLandlockRulesetAttr(tc.abi, tc.blockTCP)
			if size != tc.wantSize {
				t.Fatalf("abi=%d size=%d want=%d", tc.abi, size, tc.wantSize)
			}
			if attr.handledAccessFS != handledAccessForABI(tc.abi) {
				t.Fatalf("abi=%d handledAccessFS=%#x want=%#x", tc.abi, attr.handledAccessFS, handledAccessForABI(tc.abi))
			}
			if attr.handledAccessNet != tc.wantNet {
				t.Fatalf("abi=%d handledAccessNet=%#x want=%#x", tc.abi, attr.handledAccessNet, tc.wantNet)
			}
			if attr.scoped != tc.wantScoped {
				t.Fatalf("abi=%d scoped=%#x want=%#x", tc.abi, attr.scoped, tc.wantScoped)
			}
		})
	}
}

func TestPrepareLandlockCommandOptionalTCPBlockAndABIV6Scope(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available in PATH")
	}
	abi := LandlockABIVersion()
	if abi < 4 {
		t.Skipf("Linux kernel Landlock ABI=%d < 4; skipping live TCP/scope confinement test", abi)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)

	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	tempDir := filepath.Join(root, "tmp")
	for _, d := range []string{repoDir, tempDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Default (BlockTCPConnect: false) allows TCP connect to loopback.
	allowScript := fmt.Sprintf(`
import socket
s = socket.create_connection(("127.0.0.1", %d), timeout=2)
s.close()
print("TCP_ALLOWED")
`, tcpAddr.Port)
	cmdAllow, err := PrepareLandlockPython(context.Background(), LandlockPythonRequest{
		Config:   SandboxConfig{Mode: SandboxLandlock, BlockTCPConnect: false},
		RepoRoot: repoDir,
		WorkDir:  repoDir,
		TempDir:  tempDir,
		Script:   allowScript,
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockPython(tcp allow): %v", err)
	}
	outAllow, err := cmdAllow.CombinedOutput()
	if err != nil || !strings.Contains(string(outAllow), "TCP_ALLOWED") {
		t.Fatalf("expected TCP allowed by default, err=%v out=%s", err, string(outAllow))
	}

	// 2. BlockTCPConnect: true denies outbound TCP connect with PermissionError (EACCES).
	blockScript := fmt.Sprintf(`
import socket
try:
    s = socket.create_connection(("127.0.0.1", %d), timeout=2)
    s.close()
    raise SystemExit("FAIL: outbound TCP connect was allowed")
except PermissionError:
    print("TCP_BLOCKED")
`, tcpAddr.Port)
	cmdBlock, err := PrepareLandlockPython(context.Background(), LandlockPythonRequest{
		Config:   SandboxConfig{Mode: SandboxLandlock, BlockTCPConnect: true},
		RepoRoot: repoDir,
		WorkDir:  repoDir,
		TempDir:  tempDir,
		Script:   blockScript,
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockPython(tcp block): %v", err)
	}
	outBlock, err := cmdBlock.CombinedOutput()
	if err != nil || !strings.Contains(string(outBlock), "TCP_BLOCKED") {
		t.Fatalf("expected outbound TCP connect blocked, err=%v out=%s", err, string(outBlock))
	}

	// 3. On Landlock ABI >= 6 (Linux >= 6.12), LANDLOCK_SCOPE_SIGNAL blocks signaling parent PID.
	if abi >= 6 {
		sigScript := fmt.Sprintf(`
import os
try:
    os.kill(%d, 0)
    raise SystemExit("FAIL: signaling parent PID outside Landlock domain was allowed")
except PermissionError:
    print("SIGNAL_SCOPED")
`, os.Getpid())
		cmdSig, err := PrepareLandlockPython(context.Background(), LandlockPythonRequest{
			Config:   SandboxConfig{Mode: SandboxLandlock},
			RepoRoot: repoDir,
			WorkDir:  repoDir,
			TempDir:  tempDir,
			Script:   sigScript,
			Env:      os.Environ(),
		})
		if err != nil {
			t.Fatalf("PrepareLandlockPython(abi6 signal): %v", err)
		}
		outSig, err := cmdSig.CombinedOutput()
		if err != nil || !strings.Contains(string(outSig), "SIGNAL_SCOPED") {
			t.Fatalf("expected ABI v6 signal scope to block parent signal, err=%v out=%s", err, string(outSig))
		}
	}
}

func TestPrepareLandlockPythonSupportsShebangWrapperAndMissingExtraRWPath(t *testing.T) {
	if LandlockABIVersion() < 1 {
		t.Skip("Linux Landlock LSM not supported by current kernel")
	}
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}

	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	shimDir := filepath.Join(root, "shims")
	siblingDir := filepath.Join(root, "secret")
	tempDir := filepath.Join(root, "tmp")
	for _, d := range []string{repoDir, shimDir, siblingDir, tempDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	secretFile := filepath.Join(siblingDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	shimPath := filepath.Join(shimDir, "python3")
	shimScript := fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realPython)
	if err := os.WriteFile(shimPath, []byte(shimScript), 0o755); err != nil {
		t.Fatalf("write python3 shim: %v", err)
	}

	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	script := fmt.Sprintf(`
try:
    open(%q, "r").read()
    raise SystemExit("SECURITY_BREACH")
except PermissionError:
    print("SHIM_SANDBOX_OK")
`, secretFile)

	cmd, err := PrepareLandlockPython(context.Background(), LandlockPythonRequest{
		Config: SandboxConfig{
			Mode:         SandboxLandlock,
			ExtraRWPaths: []string{filepath.Join(root, "does-not-exist-yet")},
		},
		RepoRoot: repoDir,
		WorkDir:  repoDir,
		TempDir:  tempDir,
		Script:   script,
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockPython(shim + missing extra RW): %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shebang python3 shim failed under Landlock: %v\noutput: %s", err, string(out))
	}
	if !strings.Contains(string(out), "SHIM_SANDBOX_OK") {
		t.Fatalf("unexpected output: %s", string(out))
	}
}

func TestPrepareLandlockCommandNormalizesRelativeBinaryPath(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	relDir := filepath.Join(cwd, "localbin")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(relDir, "tool.sh")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho OK\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	otherWorkDir := t.TempDir()

	cmd, err := PrepareLandlockCommand(context.Background(), LandlockCommandRequest{
		Config:   SandboxConfig{Mode: SandboxOff},
		RepoRoot: otherWorkDir,
		WorkDir:  otherWorkDir,
		Command:  "./localbin/tool.sh",
		Env:      os.Environ(),
	})
	if err != nil {
		t.Fatalf("PrepareLandlockCommand: %v", err)
	}
	if !filepath.IsAbs(cmd.Path) {
		t.Fatalf("expected absolute cmd.Path for relative command, got %q", cmd.Path)
	}
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("expected command to run from different WorkDir, err=%v out=%q", err, string(out))
	}
}

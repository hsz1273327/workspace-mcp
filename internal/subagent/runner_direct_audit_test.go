package subagent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSanitizeDirectSubagentEnvValidatesEntrypointVars(t *testing.T) {
	uid := os.Getuid()
	goodPasswd := filepath.Join("/tmp", fmt.Sprintf("workspace-mcp-nss-%d.abc123", uid), "passwd")
	goodGroup := filepath.Join("/tmp", fmt.Sprintf("workspace-mcp-nss-%d.abc123", uid), "group")

	goodEnv := []string{
		"PATH=/usr/bin",
		"LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libnss_wrapper.so",
		"NODE_OPTIONS=--v8-pool-size=4",
		"UV_THREADPOOL_SIZE=4",
		"NSS_WRAPPER_PASSWD=" + goodPasswd,
		"NSS_WRAPPER_GROUP=" + goodGroup,
	}
	got := sanitizeDirectSubagentEnv(goodEnv)
	for _, want := range goodEnv {
		if !slices.Contains(got, want) {
			t.Errorf("expected valid entry %q to be preserved, got %v", want, got)
		}
	}

	// RPM-family /usr/lib64/libnss_wrapper.so probed by docker-entrypoint.sh must be preserved.
	if gotLib64 := sanitizeDirectSubagentEnv([]string{"LD_PRELOAD=/usr/lib64/libnss_wrapper.so"}); !slices.Contains(gotLib64, "LD_PRELOAD=/usr/lib64/libnss_wrapper.so") {
		t.Fatalf("expected /usr/lib64/libnss_wrapper.so preserved, got %v", gotLib64)
	}

	malicious := []string{
		"LD_PRELOAD=/tmp/evil.so",
		"LD_PRELOAD=/usr/lib/../tmp/libnss_wrapper.so",
		"LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libnss_wrapper.so:/tmp/evil.so",
		"LD_PRELOAD=/usr/lib/ /tmp/evil.so /usr/lib/libnss_wrapper.so",
		"LD_PRELOAD=/usr/lib/\t/tmp/evil.so\t/usr/lib/libnss_wrapper.so",
		"NODE_OPTIONS=--require=/tmp/evil.js",
		"NODE_OPTIONS=--v8-pool-size=4 --import=file:///tmp/evil.mjs",
		"NODE_OPTIONS=--v8-pool-size=999",
		"UV_THREADPOOL_SIZE=0",
		"UV_THREADPOOL_SIZE=abc",
		"NSS_WRAPPER_PASSWD=/etc/passwd",
		"NSS_WRAPPER_GROUP=/tmp/other-dir/group",
		"SSH_AUTH_SOCK=/tmp/ssh.sock",
	}
	gotBad := sanitizeDirectSubagentEnv(malicious)
	if len(gotBad) != 0 {
		t.Fatalf("expected all malicious env entries stripped, got %v", gotBad)
	}
}

func TestStageDirectNSSWrapperFilesCopiesRegularAndRejectsSymlinks(t *testing.T) {
	uid := os.Getuid()
	nssDir, err := os.MkdirTemp("", fmt.Sprintf("workspace-mcp-nss-%d.", uid))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(nssDir) }()

	passwdPath := filepath.Join(nssDir, "passwd")
	if err := os.WriteFile(passwdPath, []byte("u:x:1000:1000::/tmp:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make group a symlink so it must be rejected.
	target := filepath.Join(t.TempDir(), "real_group")
	if err := os.WriteFile(target, []byte("g:x:1000:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	groupLink := filepath.Join(nssDir, "group")
	if err := os.Symlink(target, groupLink); err != nil {
		t.Fatal(err)
	}

	ephemeral := t.TempDir()
	inEnv := []string{
		"PATH=/usr/bin",
		"NSS_WRAPPER_PASSWD=" + passwdPath,
		"NSS_WRAPPER_GROUP=" + groupLink,
	}
	out := stageDirectNSSWrapperFiles(inEnv, ephemeral)
	wantStaged := "NSS_WRAPPER_PASSWD=" + filepath.Join(ephemeral, "nss_passwd")
	if !slices.Contains(out, wantStaged) {
		t.Fatalf("expected staged passwd %q in %v", wantStaged, out)
	}
	for _, e := range out {
		if strings.HasPrefix(e, "NSS_WRAPPER_GROUP=") {
			t.Fatalf("expected symlink NSS_WRAPPER_GROUP to be stripped, got %q", e)
		}
	}
	data, err := os.ReadFile(filepath.Join(ephemeral, "nss_passwd"))
	if err != nil || !strings.Contains(string(data), "u:x:1000:1000") {
		t.Fatalf("unexpected staged passwd content: %q, %v", data, err)
	}

	// Symlinked workspace-mcp-nss-* parent directory must also be rejected.
	symlinkParent := filepath.Join(os.TempDir(), fmt.Sprintf("workspace-mcp-nss-%d.symlinktest", uid))
	_ = os.Remove(symlinkParent)
	if err := os.Symlink(nssDir, symlinkParent); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(symlinkParent) }()
	outSym := stageDirectNSSWrapperFiles([]string{"NSS_WRAPPER_PASSWD=" + filepath.Join(symlinkParent, "passwd")}, t.TempDir())
	for _, e := range outSym {
		if strings.HasPrefix(e, "NSS_WRAPPER_PASSWD=") {
			t.Fatalf("expected symlinked NSS parent directory to be rejected, got %q", e)
		}
	}
}

package subagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestR16_KillDockerRunVerifiesRunIDBeforeRawPIDSignal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc/<pid>/environ verification test requires Linux")
	}

	// Capture the cleanup script passed by killDockerRun to `docker exec ... sh -c <script>`.
	tmp := t.TempDir()
	scriptDump := filepath.Join(tmp, "cleanup.sh")
	dockerShim := filepath.Join(tmp, "docker")
	shimBody := "#!/bin/sh\n" +
		"# args: exec <container> sh -c <script> _ <pidFile> <runID>\n" +
		"printf '%s' \"$5\" > \"$DUMP_SCRIPT\"\n"
	if err := os.WriteFile(dockerShim, []byte(shimBody), 0o755); err != nil {
		t.Fatalf("write docker shim: %v", err)
	}
	t.Setenv("DUMP_SCRIPT", scriptDump)

	eng := &Engine{
		runtime:      "docker",
		dockerBinary: dockerShim,
	}
	eng.killDockerRun("test-container", "/tmp/ws-pi-run1.pid", "run-expected", os.Environ())

	rawScript, err := os.ReadFile(scriptDump)
	if err != nil {
		t.Fatalf("read captured cleanup script: %v", err)
	}
	script := string(rawScript)
	if !strings.Contains(script, `"/proc/$pid/environ"`) || !strings.Contains(script, `WORKSPACE_MCP_RUN_ID=$tag`) {
		t.Fatalf("expected cleanup script to verify /proc/$pid/environ against WORKSPACE_MCP_RUN_ID=$tag, got:\n%s", script)
	}

	// Execute the captured cleanup script against an UNRELATED process whose PID is placed in
	// pid_file (simulating PID reuse in a shared container): it must NOT be killed.
	unrelated := exec.Command("sleep", "30")
	unrelated.Env = append(os.Environ(), "WORKSPACE_MCP_RUN_ID=other-run-id")
	if err := unrelated.Start(); err != nil {
		t.Fatalf("start unrelated sleep: %v", err)
	}
	defer func() {
		_ = unrelated.Process.Kill()
		_ = unrelated.Wait()
	}()

	stalePIDFile := filepath.Join(tmp, "stale.pid")
	if err := os.WriteFile(stalePIDFile, []byte(strconv.Itoa(unrelated.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatalf("write stale pid file: %v", err)
	}
	runCleanup := exec.Command("sh", "-c", script, "_", stalePIDFile, "run-expected")
	if out, err := runCleanup.CombinedOutput(); err != nil {
		t.Fatalf("run cleanup script: %v (%s)", err, string(out))
	}

	// Verify the unrelated process is still alive (signaling 0 succeeds).
	time.Sleep(100 * time.Millisecond)
	if err := exec.Command("kill", "-0", strconv.Itoa(unrelated.Process.Pid)).Run(); err != nil {
		t.Fatalf("unrelated process was killed despite mismatched WORKSPACE_MCP_RUN_ID: %v", err)
	}
}

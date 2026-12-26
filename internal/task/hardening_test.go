package task

import (
	"bytes"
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

func TestLockedBufferStreamingRedactionAcrossChunksAndLogFile(t *testing.T) {
	secret := "sk-split-secret-1234567890"
	redact := func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte(secret), []byte("[REDACTED]"))
	}
	logPath := filepath.Join(t.TempDir(), "split-redaction.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}

	buf := newLockedBufferWithRedactor(4096, logFile, redact, len(secret))
	chunks := []string{
		"prefix-" + secret[:5],
		secret[5:17],
		secret[17:] + "-suffix",
	}
	for _, chunk := range chunks {
		if _, err := buf.Write([]byte(chunk)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	buf.Flush()
	if err := logFile.Close(); err != nil {
		t.Fatalf("close log: %v", err)
	}

	for _, got := range []string{
		string(buf.Bytes()),
		string(buf.Tail(128)),
	} {
		if strings.Contains(got, secret) || strings.Contains(got, secret[:7]) && !strings.Contains(got, "[REDACTED]") {
			t.Fatalf("secret leaked in buffer output: %q", got)
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Fatalf("expected redacted placeholder in buffer output, got %q", got)
		}
	}
	slice, _, _ := buf.Slice(0, 4096)
	if strings.Contains(string(slice), secret) || !strings.Contains(string(slice), "[REDACTED]") {
		t.Fatalf("secret leaked in Slice output: %q", string(slice))
	}

	persisted, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if strings.Contains(string(persisted), secret) || !strings.Contains(string(persisted), "[REDACTED]") {
		t.Fatalf("secret leaked in persisted log: %q", string(persisted))
	}
}

func TestRedactingWriterStreamingAcrossChunks(t *testing.T) {
	secret := "sk-redacting-writer-secret"
	var dst bytes.Buffer
	redact := func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte(secret), []byte("[REDACTED]"))
	}
	w := newRedactingWriter(&dst, redact, len(secret))
	if _, err := w.Write([]byte("a" + secret[:4])); err != nil {
		t.Fatalf("Write part1: %v", err)
	}
	if _, err := w.Write([]byte(secret[4:] + "b")); err != nil {
		t.Fatalf("Write part2: %v", err)
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	got := dst.String()
	if strings.Contains(got, secret) || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected split secret redacted by redactingWriter, got %q", got)
	}
}

func TestStartBGValueBasedRedaction(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	secret := "bg-value-secret-987654321"
	mgr.output.AddRedactValues(secret)

	script := "printf 'prefix-%s-suffix\\n' '" + secret + "'"
	info, err := mgr.StartBG(proj, proj, script, 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if strings.Contains(res.Output, secret) || !strings.Contains(res.Output, "[REDACTED]") {
		t.Fatalf("expected start_bg output to redact secret value, got %q", res.Output)
	}
	logBytes, err := os.ReadFile(res.Task.LogPath)
	if err != nil {
		t.Fatalf("read bg log: %v", err)
	}
	if strings.Contains(string(logBytes), secret) || !strings.Contains(string(logBytes), "[REDACTED]") {
		t.Fatalf("expected start_bg log to redact secret value, got %q", string(logBytes))
	}
}

func TestStartBGStartFailureRemovesLogFile(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/demo"
	repoDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()
	output := security.NewOutputProcessor(logDir, 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		MaxBGTimeout:       30 * time.Second,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	defer mgr.Shutdown()

	fakeBin := t.TempDir()
	fakeBash := filepath.Join(fakeBin, "bash")
	if err := os.WriteFile(fakeBash, []byte("#!/nonexistent/interpreter\n"), 0o755); err != nil {
		t.Fatalf("write fake bash: %v", err)
	}
	t.Setenv("PATH", fakeBin)

	if _, err := mgr.StartBG(proj, proj, "echo hi", 5*time.Second); err == nil {
		t.Fatal("expected StartBG to fail when bash cannot be started")
	}
	entries, err := os.ReadDir(logDir)
	if err != nil {
		t.Fatalf("read log dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".log") {
			t.Fatalf("expected failed StartBG to remove zero-byte log file, found %q", entry.Name())
		}
	}
}

func TestRunBashAndRunControlCLIRejectAfterShutdown(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	mgr.Shutdown()

	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 2*time.Second); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected RunBash to reject after Shutdown, got %v", err)
	}
	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{Action: "branch_list", Project: proj, WorkDir: proj}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected RunControlCLI to reject after Shutdown, got %v", err)
	}
}

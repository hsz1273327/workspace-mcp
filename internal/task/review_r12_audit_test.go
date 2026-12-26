package task

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	wruntime "github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestR12ExternalBGRedactsOutputProcessorAndCallerSecrets(t *testing.T) {
	wsRoot := t.TempDir()
	project := "github.com/owner/repo"
	repoDir := filepath.Join(wsRoot, "github.com", "owner", "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	logDir := t.TempDir()
	outProc := security.NewOutputProcessor(logDir, 4096, nil)
	globalSecret := "r12-global-control-plane-secret-value-9876543210"
	callerSecret := "r12-subagent-caller-secret-value-0123456789"
	outProc.AddRedactValues(globalSecret)

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{project}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := wruntime.NewRouter(wruntime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, outProc, Limits{
		MaxBGTasks:       4,
		DefaultBGTimeout: 30 * time.Second,
		MaxBGTimeout:     time.Minute,
	})

	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         "review",
		Project:      project,
		WorkDir:      repoDir,
		RepoRoot:     repoDir,
		CommandLabel: "mock-pi-redaction",
		ReadOnly:     true,
		Redact: func(b []byte) []byte {
			return bytes.ReplaceAll(b, []byte(callerSecret), []byte("[REDACTED]"))
		},
		RedactMaxLen: len(callerSecret),
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(taskCtx, "/bin/sh", "-c", `printf "global=%s caller=%s\n" "$1" "$2"`, "--", globalSecret, callerSecret)
			cmd.Dir = repoDir
			return cmd, nil, nil
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}

	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 16384, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if strings.Contains(res.Output, globalSecret) || strings.Contains(res.Output, callerSecret) {
		t.Fatalf("expected WaitBG output to redact both global and caller secrets, got: %q", res.Output)
	}
	if strings.Count(res.Output, "[REDACTED]") < 2 {
		t.Fatalf("expected [REDACTED] markers in WaitBG output, got: %q", res.Output)
	}
	logBytes, err := os.ReadFile(res.Task.LogPath)
	if err != nil {
		t.Fatalf("read task log %q: %v", res.Task.LogPath, err)
	}
	if strings.Contains(string(logBytes), globalSecret) || strings.Contains(string(logBytes), callerSecret) {
		t.Fatalf("expected persisted task log to redact both global and caller secrets, got: %q", string(logBytes))
	}
}

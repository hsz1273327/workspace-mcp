package task

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	rt "github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestExternalBG_RedactsUnescapedSecretsInFormatSummary_R21(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell test")
	}
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	secret := "MY_SUPER_SECRET_TOKEN_R21"
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, rt.NewRouter(rt.ModeDirect, nil, ""), outProc, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   15 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	// Emit JSON-escaped secret ("MY\u005fSUPER\u005fSECRET\u005fTOKEN\u005fR21") so the raw
	// stream redactor does not see the literal token until FormatSummary unescapes JSON.
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         BGTaskKindReview,
		Project:      "github.com/org/demo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "test-json-summary-redaction",
		RuntimeMode:  rt.ModeDirect,
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(taskCtx, "sh", "-c", `printf '{"msg":"MY\\u005fSUPER\\u005fSECRET\\u005fTOKEN\\u005fR21"}\n'`)
			return cmd, nil, nil
		},
		Redact: func(b []byte) []byte {
			return bytes.ReplaceAll(b, []byte(secret), []byte("[REDACTED]"))
		},
		FormatSummary: func(raw []byte) string {
			var payload struct {
				Msg string `json:"msg"`
			}
			if err := json.Unmarshal(bytes.TrimSpace(raw), &payload); err != nil {
				return ""
			}
			return "Summary: " + payload.Msg
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}

	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 32768, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if strings.Contains(res.Output, secret) {
		t.Fatalf("WaitBG leaked unredacted secret from FormatSummary: %q", res.Output)
	}
	if !strings.Contains(res.Output, "[REDACTED]") {
		t.Fatalf("expected redacted summary marker in WaitBG output, got %q", res.Output)
	}
}

func TestReserveSyncSlot_EnforcesMaxSyncTasks_R21(t *testing.T) {
	root := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, rt.NewRouter(rt.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{
		MaxSyncTasks: 2,
	})
	t.Cleanup(mgr.Shutdown)

	rel1, _, err := mgr.reserveSyncSlot(filepath.Join(root, "a"))
	if err != nil {
		t.Fatalf("reserve 1: %v", err)
	}
	rel2, _, err := mgr.reserveSyncSlot("")
	if err != nil {
		t.Fatalf("reserve 2 (empty key): %v", err)
	}
	if _, _, err := mgr.reserveSyncSlot(filepath.Join(root, "b")); err == nil || !strings.Contains(err.Error(), "too many concurrent sync tasks") {
		t.Fatalf("expected too many concurrent sync tasks error on 3rd slot, got %v", err)
	}
	rel2()
	rel3, _, err := mgr.reserveSyncSlot(filepath.Join(root, "b"))
	if err != nil {
		t.Fatalf("reserve 3 after release: %v", err)
	}
	rel1()
	rel3()
	mgr.mu.Lock()
	active := mgr.activeSyncTotal
	mgr.mu.Unlock()
	if active != 0 {
		t.Fatalf("expected activeSyncTotal=0 after releasing all slots, got %d", active)
	}
}

func TestCloneLock_RejectsCloneLockSuffixAndNonRegularLock_R21(t *testing.T) {
	for _, bad := range []string{"foo.clone.lock", "FOO.CLONE.LOCK", "foo.clone.lock.1234", "foo.clone.lock."} {
		if isValidRepoSegment(bad) {
			t.Fatalf("expected isValidRepoSegment(%q) to be false", bad)
		}
	}

	parent := t.TempDir()
	target := filepath.Join(parent, "repo")
	lockPath := target + ".clone.lock"
	if err := os.MkdirAll(lockPath, 0o755); err != nil {
		t.Fatalf("mkdir colliding lock dir: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(lockPath, oldTime, oldTime)

	if _, err := acquireCloneLock(lockPath, "github.com/org/repo", time.Minute); err == nil {
		t.Fatal("expected acquireCloneLock to refuse reclaiming a non-regular directory at lockPath")
	}
	if info, err := os.Lstat(lockPath); err != nil || !info.IsDir() {
		t.Fatalf("expected colliding directory at %q to remain intact, stat err=%v", lockPath, err)
	}
}

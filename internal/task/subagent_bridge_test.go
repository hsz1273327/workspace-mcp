package task

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestSubagentDevContainerBridgeFailClosedAndCredentialIsolation(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-super-secret-value")
	t.Setenv("GH_TOKEN", "ghp_super_secret_token")

	root := t.TempDir()
	proj := "github.com/org/demo"
	repoRoot := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	// Fake devcontainer CLI that executes the command locally with the sanitized env.
	fakeDC := filepath.Join(t.TempDir(), "devcontainer")
	fakeDCScript := "#!/bin/sh\nif [ \"$1\" = \"exec\" ]; then\n  shift\n  while [ \"$#\" -gt 0 ]; do\n    case \"$1\" in\n      --workspace-folder|--remote-env) shift 2 ;;\n      *) break ;;\n    esac\n  done\n  exec \"$@\"\nfi\nexit 0\n"
	if err := os.WriteFile(fakeDC, []byte(fakeDCScript), 0o755); err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, fakeDC)
	outProc := security.NewOutputProcessor(t.TempDir(), 16384, []string{"ANTHROPIC_API_KEY", "GH_TOKEN"})
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         2,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	ctx := context.Background()

	// 0. ModeDirect router must FAIL CLOSED even with a valid devcontainer.json.
	directMgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
	})
	if _, err := directMgr.StartSubagentDevContainerBridge(ctx, proj, repoRoot, repoRoot); err == nil || !strings.Contains(err.Error(), "direct") {
		t.Fatalf("expected fail-closed error when runtime.mode is direct, got: %v", err)
	}

	// 1. Missing .devcontainer/devcontainer.json -> FAIL CLOSED (no silent downgrade).
	if _, err := mgr.StartSubagentDevContainerBridge(ctx, proj, repoRoot, repoRoot); err == nil {
		t.Fatal("expected fail-closed error when .devcontainer/devcontainer.json is missing")
	}

	// 2. Unsafe .devcontainer/devcontainer.json (--privileged) -> FAIL CLOSED.
	dcDir := filepath.Join(repoRoot, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"golang:1.25","runArgs":["--privileged"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartSubagentDevContainerBridge(ctx, proj, repoRoot, repoRoot); err == nil {
		t.Fatal("expected fail-closed error for unsafe devcontainer.json")
	}

	// 3. Valid devcontainer.json + activeLifecycle -> REJECTED.
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"golang:1.25"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.activeLifecycle[repoRoot] = 1
	mgr.mu.Unlock()
	if _, err := mgr.StartSubagentDevContainerBridge(ctx, proj, repoRoot, repoRoot); err == nil || !strings.Contains(err.Error(), "lifecycle") {
		t.Fatalf("expected lifecycle conflict error, got: %v", err)
	}
	mgr.mu.Lock()
	delete(mgr.activeLifecycle, repoRoot)
	mgr.mu.Unlock()

	// 4. Valid devcontainer.json -> bridge starts, enforces bearer token, executes command,
	//    and NEVER exposes ANTHROPIC_API_KEY or GH_TOKEN.
	br, err := mgr.StartSubagentDevContainerBridge(ctx, proj, repoRoot, repoRoot)
	if err != nil {
		t.Fatalf("StartSubagentDevContainerBridge failed: %v", err)
	}
	defer br.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "unix", br.SocketPath())
			},
		},
		Timeout: 10 * time.Second,
	}

	// Unauthorized request -> 401
	unauthReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/exec", bytes.NewBufferString(`{"command":"echo hi"}`))
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth request error: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing bearer token, got %d", unauthResp.StatusCode)
	}

	// Authorized request: verify output & zero credential leakage
	authReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/exec", bytes.NewBufferString(`{"command":"printf 'key=%s;tok=%s' \"${ANTHROPIC_API_KEY:-}\" \"${GH_TOKEN:-}\""}`))
	authReq.Header.Set("Authorization", "Bearer "+br.Token())
	authReq.Header.Set("Content-Type", "application/json")
	authResp, err := client.Do(authReq)
	if err != nil {
		t.Fatalf("auth request error: %v", err)
	}
	defer func() { _ = authResp.Body.Close() }()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from bridge, got %d", authResp.StatusCode)
	}
	var syncRes SyncResult
	if err := json.NewDecoder(authResp.Body).Decode(&syncRes); err != nil {
		t.Fatalf("decode bridge response: %v", err)
	}
	if syncRes.ExitCode != 0 || syncRes.Output != "key=;tok=" {
		t.Fatalf("expected isolated env output 'key=;tok=', got exit=%d output=%q", syncRes.ExitCode, syncRes.Output)
	}

	// 5. Close removes socket and temp dir cleanly.
	brDir := br.Dir()
	sockPath := br.SocketPath()
	if brDir == "" {
		t.Fatal("expected non-empty bridge Dir()")
	}
	br.Close()
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected bridge socket to be removed after Close, stat err=%v", err)
	}
	if _, err := os.Stat(brDir); !os.IsNotExist(err) {
		t.Fatalf("expected bridge dir to be removed after Close, stat err=%v", err)
	}
}

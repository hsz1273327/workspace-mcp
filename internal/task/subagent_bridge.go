package task

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	bridgeTokenBytes = 32
	// BridgeTokenHexLen is the hex-encoded length of the ephemeral DevContainer bridge bearer token.
	BridgeTokenHexLen = bridgeTokenBytes * 2
	// BridgeTokenMaxEscapedLen is the worst-case byte length of a BridgeTokenHexLen token
	// across MaxJSONEscapeDecodeDepth (4) layers of backslash-doubled or \u005c-chain JSON
	// escaping (JSONEscapeStreamOverlapFactor = 21 bytes per hex char = 1344 bytes; rare
	// recursive \u00XX-of-escape-syntax 6^k encodings are excluded from streaming overlap).
	BridgeTokenMaxEscapedLen = BridgeTokenHexLen * security.JSONEscapeStreamOverlapFactor

	maxBridgeRequestBytes = 1024 * 1024 // 1 MiB
	dcExecHelperScript    = `#!/bin/sh
set -eu
if [ "$#" -lt 1 ]; then
  echo "usage: $0 <command>" >&2
  exit 2
fi
if [ "$#" -eq 1 ]; then
  CMD="$1"
else
  CMD=""
  for arg in "$@"; do
    escaped=$(printf '%s' "$arg" | sed "s/'/'\\\\''/g")
    if [ -z "$CMD" ]; then
      CMD="'$escaped'"
    else
      CMD="$CMD '$escaped'"
    fi
  done
fi
SOCK="${WORKSPACE_MCP_DC_BRIDGE_SOCK:?missing WORKSPACE_MCP_DC_BRIDGE_SOCK}"
TOKEN="${WORKSPACE_MCP_DC_BRIDGE_TOKEN:?missing WORKSPACE_MCP_DC_BRIDGE_TOKEN}"
exec python3 - "$SOCK" "$TOKEN" "$CMD" <<'PY'
import http.client, json, socket, sys

sock_path, token, command = sys.argv[1], sys.argv[2], sys.argv[3]

class UnixHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        self.sock = s

conn = UnixHTTPConnection("localhost")
body = json.dumps({"command": command}).encode("utf-8")
conn.request("POST", "/exec", body=body, headers={
    "Content-Type": "application/json",
    "Authorization": "Bearer " + token,
})
resp = conn.getresponse()
raw = resp.read().decode("utf-8", errors="replace")
if resp.status != 200:
    sys.stderr.write(raw + "\n")
    sys.exit(1)
data = json.loads(raw)
out = data.get("output", "")
if out:
    sys.stdout.write(out)
sys.exit(int(data.get("exit_code", 0)))
PY
`
)

// SubagentExecBridge hosts an ephemeral, per-task Unix-socket HTTP bridge on the control
// plane that routes dispatch_subagent shell commands into the target repository's DevContainer
// without ever leaking LLM API keys, OAuth secrets, or forge tokens into the container.
type SubagentExecBridge struct {
	dir       string
	sockPath  string
	execBin   string
	token     string
	server    *http.Server
	cancel    context.CancelFunc
	closeOnce sync.Once
}

type bridgeExecRequest struct {
	Command    string `json:"command"`
	WorkDir    string `json:"work_dir,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// StartSubagentDevContainerBridge validates DevContainer readiness (fail-closed, never
// silently downgrading to direct host execution) and starts an ephemeral control-plane
// execution bridge bound to a 0700 temp directory.
func (m *Manager) StartSubagentDevContainerBridge(ctx context.Context, project, repoRoot, workDir string) (*SubagentExecBridge, error) {
	if m.router == nil {
		return nil, fmt.Errorf("devcontainer bridge fail-closed for %q: runtime router is not configured", project)
	}
	if m.router.EffectiveMode(project) == runtime.ModeDirect {
		return nil, fmt.Errorf("devcontainer bridge fail-closed for %q: runtime.mode is direct (DevContainer execution is disabled)", project)
	}
	if err := m.router.ValidateDevContainerConfig(repoRoot); err != nil {
		return nil, fmt.Errorf("devcontainer bridge fail-closed for %q: %w", project, err)
	}
	executor, err := m.router.ResolveChecked(project, repoRoot)
	if err != nil {
		return nil, fmt.Errorf("devcontainer bridge fail-closed for %q: %w", project, err)
	}
	if executor.Mode() != runtime.ModeDevContainer {
		return nil, fmt.Errorf("devcontainer bridge fail-closed for %q: resolved runtime mode is %s, not devcontainer", project, executor.Mode())
	}
	if m.IsLifecycleActive(repoRoot) {
		return nil, fmt.Errorf("devcontainer bridge rejected for %q: a DevContainer lifecycle operation is currently active", project)
	}

	var rnd [bridgeTokenBytes]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("generate bridge token: %w", err)
	}
	token := hex.EncodeToString(rnd[:])

	dir, err := os.MkdirTemp("", "workspace-mcp-dc-bridge-*")
	if err != nil {
		return nil, fmt.Errorf("create bridge dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("chmod bridge dir: %w", err)
	}

	sockDir := filepath.Join(dir, "sock")
	if err := os.Mkdir(sockDir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("create bridge sock dir: %w", err)
	}
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("create bridge bin dir: %w", err)
	}

	sockPath := filepath.Join(sockDir, "bridge.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("listen bridge unix socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("chmod bridge socket: %w", err)
	}

	execBin := filepath.Join(binDir, "dc-exec")
	if err := os.WriteFile(execBin, []byte(dcExecHelperScript), 0o500); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("write dc-exec helper: %w", err)
	}

	ownerTaskID := ExternalBGTaskIDFromContext(ctx)
	bridgeCtx, cancel := context.WithCancel(ctx)
	expectedAuth := "Bearer " + token

	mux := http.NewServeMux()
	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gotAuth := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(gotAuth), []byte(expectedAuth)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, readErr := io.ReadAll(io.LimitReader(r.Body, maxBridgeRequestBytes+1))
		if readErr != nil || len(body) > maxBridgeRequestBytes {
			http.Error(w, "invalid or oversized request body", http.StatusBadRequest)
			return
		}
		var req bridgeExecRequest
		if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Command) == "" {
			http.Error(w, "command is required", http.StatusBadRequest)
			return
		}

		targetDir := workDir
		if wd := strings.TrimSpace(req.WorkDir); wd != "" {
			targetDir = wd
		}
		timeout, err := parseOptionalTimeoutSec("timeout_sec", req.TimeoutSec)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Execute strictly through Manager.runBashFromBridge, which enforces DevContainer routing,
		// SanitizeDevContainerEnv (zero secret leakage), activeLifecycle checks, and shutdown.
		res, runErr := m.runBashFromBridge(bridgeCtx, project, targetDir, req.Command, timeout, ownerTaskID)
		if runErr != nil {
			http.Error(w, runErr.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
	}
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			_ = serveErr
		}
	}()

	// Pin/remember this repo as DevContainer-backed only after lifecycle checks and
	// bridge initialization succeed so failed attempts never pollute tracking state.
	m.router.MarkDevContainerTracked(repoRoot)

	return &SubagentExecBridge{
		dir:      dir,
		sockPath: sockPath,
		execBin:  execBin,
		token:    token,
		server:   srv,
		cancel:   cancel,
	}, nil
}

// IsLifecycleActive reports whether a DevContainer lifecycle mutation is currently active for repoRoot.
func (m *Manager) IsLifecycleActive(repoRoot string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeLifecycle[repoRoot] > 0
}

// IsLifecycleActiveForPath resolves a workspace path to its canonical repository root and
// reports whether a DevContainer lifecycle mutation is currently active for that repository.
func (m *Manager) IsLifecycleActiveForPath(rawPath string) bool {
	if m == nil || m.guard == nil {
		return false
	}
	resolved, err := m.guard.Resolve(rawPath)
	if err != nil {
		return false
	}
	proj := m.guard.ProjectID(resolved)
	if proj == "" {
		return false
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	return m.IsLifecycleActive(repoRoot)
}

// IsScopedDispatchActiveForPath resolves a workspace path to its canonical repository root and
// reports whether a role-scoped subagent dispatch is currently active for that repository.
func (m *Manager) IsScopedDispatchActiveForPath(rawPath string) bool {
	if m == nil || m.guard == nil {
		return false
	}
	resolved, err := m.guard.Resolve(rawPath)
	if err != nil {
		return false
	}
	proj := m.guard.ProjectID(resolved)
	if proj == "" {
		return false
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(proj))
	return m.IsScopedDispatchActive(repoRoot)
}

// Dir returns the ephemeral 0700 directory hosting the bridge Unix socket and dc-exec helper.
func (b *SubagentExecBridge) Dir() string {
	if b == nil {
		return ""
	}
	return b.dir
}

// SocketDir returns the ephemeral 0700 directory hosting only the bridge Unix socket (RW, noexec).
func (b *SubagentExecBridge) SocketDir() string {
	if b == nil || b.sockPath == "" {
		return ""
	}
	return filepath.Dir(b.sockPath)
}

// ExecBin returns the absolute path to the read-only dc-exec helper script.
func (b *SubagentExecBridge) ExecBin() string {
	if b == nil {
		return ""
	}
	return b.execBin
}

// SocketPath returns the bridge Unix socket path.
func (b *SubagentExecBridge) SocketPath() string {
	if b == nil {
		return ""
	}
	return b.sockPath
}

// Token returns the per-run bearer token for the bridge.
func (b *SubagentExecBridge) Token() string {
	if b == nil {
		return ""
	}
	return b.token
}

// EnvVars returns the environment variables to inject into a bridged dispatch_subagent process.
func (b *SubagentExecBridge) EnvVars() []string {
	if b == nil {
		return nil
	}
	return []string{
		"WORKSPACE_MCP_DC_BRIDGE_SOCK=" + b.sockPath,
		"WORKSPACE_MCP_DC_BRIDGE_TOKEN=" + b.token,
		"WORKSPACE_MCP_DC_EXEC_BIN=" + b.execBin,
	}
}

// PromptNotice returns an operational notice instructing the subagent to route build/test
// commands through the control-plane DevContainer bridge.
func (b *SubagentExecBridge) PromptNotice() string {
	if b == nil {
		return ""
	}
	return "[Control-Plane DevContainer Bridge Active] Run build, test, and lint commands inside the repository's DevContainer using: \"$WORKSPACE_MCP_DC_EXEC_BIN\" \"<command>\".\n\n"
}

// Close terminates the bridge server, cancels any in-flight bridged commands, and removes the temp directory.
func (b *SubagentExecBridge) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		if b.cancel != nil {
			b.cancel()
		}
		if b.server != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if err := b.server.Shutdown(shutCtx); err != nil {
				_ = b.server.Close()
			}
			cancel()
		}
		if b.dir != "" {
			_ = os.RemoveAll(b.dir)
		}
	})
}

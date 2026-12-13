package security

import (
	"fmt"
	"strings"
)

// LandlockExecFlag is the internal sentinel argv[1] used when workspace-mcp re-execs
// itself in a short-lived child process to enforce a Linux Landlock LSM ruleset
// before execve'ing python3.
const LandlockExecFlag = "__workspace_mcp_landlock_exec__"

const landlockSpecEnv = "_WORKSPACE_MCP_LANDLOCK_SPEC"

// PythonSandboxMode controls whether control-plane run_python applies Linux Landlock
// kernel filesystem confinement.
type PythonSandboxMode string

const (
	// PythonSandboxLandlock (default) enforces Linux Landlock confinement and fails
	// closed on Linux kernels that lack Landlock support. On non-Linux hosts it logs
	// a warning and executes python3 directly.
	PythonSandboxLandlock PythonSandboxMode = "landlock"
	// PythonSandboxAuto enforces Linux Landlock when supported by the kernel and
	// falls back with a warning on unsupported kernels or non-Linux hosts.
	PythonSandboxAuto PythonSandboxMode = "auto"
	// PythonSandboxOff explicitly disables the Landlock filesystem sandbox.
	PythonSandboxOff PythonSandboxMode = "off"
)

// PythonSandboxConfig configures Linux Landlock confinement for control-plane DirectExecutor commands.
type PythonSandboxConfig struct {
	Mode            PythonSandboxMode
	ExtraROPaths    []string
	ExtraRWPaths    []string
	BlockTCPConnect bool
}

// NormalizePythonSandboxMode validates and normalizes a raw mode string (empty defaults to "landlock").
func NormalizePythonSandboxMode(raw string) (PythonSandboxMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(PythonSandboxLandlock):
		return PythonSandboxLandlock, nil
	case string(PythonSandboxAuto):
		return PythonSandboxAuto, nil
	case string(PythonSandboxOff):
		return PythonSandboxOff, nil
	default:
		return "", fmt.Errorf("invalid execution.python_sandbox %q (must be landlock, auto, or off)", raw)
	}
}

// LandlockPythonRequest describes a single control-plane python3 invocation to prepare.
type LandlockPythonRequest struct {
	Config   PythonSandboxConfig
	RepoRoot string
	WorkDir  string
	TempDir  string
	Script   string
	Env      []string
}

// LandlockCommandRequest describes a single control-plane DirectExecutor command
// invocation (such as python3 or bash) to run under Linux Landlock confinement.
type LandlockCommandRequest struct {
	Config   PythonSandboxConfig
	RepoRoot string
	WorkDir  string
	TempDir  string
	Command  string
	Args     []string
	Env      []string
}

type landlockExecSpec struct {
	TargetBinary    string   `json:"target_binary"`
	RWPaths         []string `json:"rw_paths"`
	ROExecPaths     []string `json:"ro_exec_paths"`
	DevRWFiles      []string `json:"dev_rw_files"`
	AllowRWExec     bool     `json:"allow_rw_exec,omitempty"`
	BlockTCPConnect bool     `json:"block_tcp_connect,omitempty"`
	RequireTCPBlock bool     `json:"require_tcp_block,omitempty"`
}

func withTempDirEnv(env []string, tempDir string) []string {
	out := make([]string, 0, len(env)+4)
	for _, kv := range env {
		if strings.HasPrefix(kv, "TMPDIR=") ||
			strings.HasPrefix(kv, "TEMP=") ||
			strings.HasPrefix(kv, "TMP=") ||
			strings.HasPrefix(kv, landlockSpecEnv+"=") {
			continue
		}
		out = append(out, kv)
	}
	if tempDir != "" {
		out = append(out, "TMPDIR="+tempDir, "TEMP="+tempDir, "TMP="+tempDir)
	}
	return out
}

func stripLandlockSpecEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, landlockSpecEnv+"=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

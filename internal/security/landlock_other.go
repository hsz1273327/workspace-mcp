//go:build !linux

package security

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
)

var nonLinuxLandlockWarnOnce sync.Once

// LandlockABIVersion always returns 0 on non-Linux operating systems.
func LandlockABIVersion() int {
	return 0
}

// MaybeRunLandlockHelper is a no-op on non-Linux operating systems.
func MaybeRunLandlockHelper() bool {
	return false
}

// PrepareLandlockPython delegates to PrepareLandlockCommand on non-Linux hosts:
// SandboxLandlock fails closed, SandboxAuto logs a one-time warning and executes
// directly, and SandboxOff executes directly without a warning.
func PrepareLandlockPython(ctx context.Context, req LandlockPythonRequest) (*exec.Cmd, error) {
	return PrepareLandlockCommand(ctx, LandlockCommandRequest{
		Config:   req.Config,
		RepoRoot: req.RepoRoot,
		WorkDir:  req.WorkDir,
		TempDir:  req.TempDir,
		Command:  "python3",
		Args:     []string{"-c", req.Script},
		Env:      req.Env,
	})
}

// PrepareLandlockCommand executes a DirectExecutor command directly on non-Linux hosts,
// failing closed whenever Landlock, TCP blocking, or read-only/no-exec confinement is required.
func PrepareLandlockCommand(ctx context.Context, req LandlockCommandRequest) (*exec.Cmd, error) {
	mode := req.Config.Mode
	if mode == "" {
		mode = SandboxLandlock
	}
	//Why: Silently running unsandboxed on non-Linux when landlock, block_tcp, or read-only/no-exec
	// confinement was requested would silently drop mandatory security boundaries. Only permit
	// non-Linux direct execution when mode is explicitly "off" or "auto" with no hard confinement flags.
	if mode == SandboxLandlock {
		return nil, errors.New("Linux Landlock sandbox is required (mode=landlock) but unsupported on this OS; set execution.sandbox.mode to \"auto\" or \"off\" to opt out")
	}
	if req.Config.BlockTCPConnect || req.ReadOnlyRepo || req.DisallowRWExec {
		return nil, fmt.Errorf("Linux Landlock confinement (block_tcp=%t, read_only=%t, disallow_rw_exec=%t) is unsupported on this OS", req.Config.BlockTCPConnect, req.ReadOnlyRepo, req.DisallowRWExec)
	}
	if mode != SandboxOff {
		nonLinuxLandlockWarnOnce.Do(func() {
			slog.Warn("Linux Landlock sandbox is only supported on Linux; running control-plane commands without Landlock confinement on this OS",
				"mode", mode,
			)
		})
	}

	command := strings.TrimSpace(req.Command)
	if command == "" {
		return nil, errors.New("landlock command cannot be empty")
	}
	targetBin, err := exec.LookPath(command)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, targetBin, req.Args...)
	cmd.Dir = req.WorkDir
	cmd.Env = withTempDirEnv(req.Env, req.TempDir)
	return cmd, nil
}

//go:build !linux

package security

import (
	"context"
	"errors"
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

// PrepareLandlockPython executes python3 directly on non-Linux hosts, logging a
// one-time warning when sandbox mode is not explicitly "off".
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
// logging a one-time warning when sandbox mode is not explicitly "off".
func PrepareLandlockCommand(ctx context.Context, req LandlockCommandRequest) (*exec.Cmd, error) {
	mode := req.Config.Mode
	if mode == "" {
		mode = SandboxLandlock
	}
	if mode != SandboxOff || req.Config.BlockTCPConnect {
		nonLinuxLandlockWarnOnce.Do(func() {
			slog.Warn("Linux Landlock sandbox is only supported on Linux; running control-plane commands without Landlock confinement on this OS",
				"mode", mode,
				"block_tcp", req.Config.BlockTCPConnect,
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

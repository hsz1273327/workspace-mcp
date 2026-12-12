//go:build !linux

package security

import (
	"context"
	"log/slog"
	"os/exec"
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
	mode := req.Config.Mode
	if mode == "" {
		mode = PythonSandboxLandlock
	}
	if mode != PythonSandboxOff {
		nonLinuxLandlockWarnOnce.Do(func() {
			slog.Warn("Linux Landlock sandbox is only supported on Linux; running run_python without Landlock confinement on this OS")
		})
	}

	pythonBin, err := exec.LookPath("python3")
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, pythonBin, "-c", req.Script)
	cmd.Dir = req.WorkDir
	cmd.Env = withTempDirEnv(req.Env, req.TempDir)
	return cmd, nil
}

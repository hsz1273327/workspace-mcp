//go:build !linux && !darwin && !dragonfly && !freebsd && !openbsd && !netbsd

package procutil

import "os/exec"

// WaitBeforeReap is a no-op on platforms without a non-reaping exit wait API
// (e.g. Windows, where KillProcessGroup delegates to os.Process.Kill()).
func WaitBeforeReap(cmd *exec.Cmd) bool {
	return false
}

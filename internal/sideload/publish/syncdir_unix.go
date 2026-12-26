//go:build !windows

package publish

import (
	"errors"
	"os"
	"syscall"
)

// syncDirRoot fsyncs a pinned directory handle to persist link/unlink/rmdir
// metadata entries across power loss, ignoring unsupported-fsync errnos.
func syncDirRoot(dirRoot *os.Root) error {
	if dirRoot == nil {
		return nil
	}
	df, err := dirRoot.Open(".")
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		if errors.Is(syncErr, syscall.EINVAL) || errors.Is(syncErr, syscall.ENOSYS) || errors.Is(syncErr, syscall.ENOTSUP) {
			return closeErr
		}
		return syncErr
	}
	return closeErr
}

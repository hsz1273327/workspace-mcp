//go:build windows

package publish

import "os"

// syncDirRoot is a no-op on Windows.
// Why: os.Root.Open(".") opens a read-only directory handle, and Windows
// FlushFileBuffers requires write access and fails on directory handles.
func syncDirRoot(_ *os.Root) error {
	return nil
}

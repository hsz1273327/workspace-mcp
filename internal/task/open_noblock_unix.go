//go:build unix

package task

import (
	"os"
	"syscall"
)

// openReadOnlyNoBlock opens a repo-relative path under root with O_NONBLOCK so a FIFO
// planted in a repository cannot block the control plane indefinitely.
func openReadOnlyNoBlock(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

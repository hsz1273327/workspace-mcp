//go:build !unix

package task

import "os"

func openReadOnlyNoBlock(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}

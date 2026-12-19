//go:build unix && !linux

package security

import "golang.org/x/sys/unix"

func openInDirFD(dirfd int, rel string, segments []string, rejectSymlinks bool) (int, error) {
	if rejectSymlinks {
		return openNoSymlinksStepwise(dirfd, segments)
	}
	return openatRetryEINTR(dirfd, rel, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC)
}

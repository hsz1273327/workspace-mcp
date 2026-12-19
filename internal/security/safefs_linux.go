//go:build linux

package security

import (
	"errors"

	"golang.org/x/sys/unix"
)

func openInDirFD(dirfd int, rel string, segments []string, rejectSymlinks bool) (int, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH,
	}
	if rejectSymlinks {
		how.Resolve |= unix.RESOLVE_NO_SYMLINKS
	}
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Openat2(dirfd, rel, how)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err == nil {
		return fd, nil
	}
	//Why: Older kernels or strict seccomp profiles may block openat2 with ENOSYS/EPERM/EOPNOTSUPP;
	// fall back to component-pinned openat(O_DIRECTORY|O_NOFOLLOW) on the same pinned dirfd.
	// This fallback intentionally fails closed on symlinks even when rejectSymlinks is false;
	// never fall back to plain openat(dirfd, rel), which follows symlinks and could escape root.
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EOPNOTSUPP) {
		return openNoSymlinksStepwise(dirfd, segments)
	}
	return -1, err
}

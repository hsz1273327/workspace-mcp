//go:build unix && !linux

package security

// Why: Non-Linux Unix platforms lack openat2(RESOLVE_BENEATH); always walk components
// with openat(O_DIRECTORY|O_NOFOLLOW) so SafeRoot never follows symlinks that could
// escape the pinned root directory.
func openInDirFD(dirfd int, _ string, segments []string, _ bool) (int, error) {
	return openNoSymlinksStepwise(dirfd, segments)
}

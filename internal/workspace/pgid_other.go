//go:build !unix

package workspace

import "os/exec"

func configureWorkspaceCmdGroup(_ *exec.Cmd) {}

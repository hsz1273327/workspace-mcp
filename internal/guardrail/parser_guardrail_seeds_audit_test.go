package guardrail

import "testing"

func TestSeedAllowlistedSyscallImportStillRejectsForkExec(t *testing.T) {
	redForkExec := `package sample
import "syscall"
func spawnFork() (int, error) {
	return syscall.ForkExec("/usr/bin/git", []string{"git", "status"}, nil)
}
`
	opts := scanOptions{
		subprocessImportAllow: map[string][]string{
			"internal/sample/syscall_spawn.go": {"syscall"},
		},
	}
	assertViolations(t, "internal/sample/syscall_spawn.go", redForkExec, opts, ruleUnallowlistedExecCommand)
}

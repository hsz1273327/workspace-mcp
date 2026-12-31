package guardrail

import "testing"

func TestRule1ARejectsDirectSyscallAndUnixSpawnInAllowlistedFiles(t *testing.T) {
	opts := scanOptions{
		subprocessImportAllow: map[string][]string{
			"internal/security/safefs_unix.go":    {"golang.org/x/sys/unix", "syscall"},
			"internal/security/landlock_linux.go": {"syscall"},
		},
	}

	// Allowlisted import file calling unix.Exec, unix.ForkExec, unix.StartProcess must be rejected.
	unixSrc := []byte(`package security
import "golang.org/x/sys/unix"
func badUnix() {
	_ = unix.Exec("/bin/sh", nil, nil)
	_, _ = unix.ForkExec("/bin/sh", nil, nil)
	_, _ = unix.StartProcess("/bin/sh", nil, nil)
}
`)
	res, err := scanSource("internal/security/safefs_unix.go", unixSrc, opts)
	if err != nil {
		t.Fatalf("scanSource unix: %v", err)
	}
	if len(res.violations) != 3 {
		t.Fatalf("expected 3 violations for unix Exec/ForkExec/StartProcess, got %d: %v", len(res.violations), res.violations)
	}

	// A method named MaybeRunLandlockHelper on a receiver in landlock_linux.go must NOT
	// inherit the package-level function exemption for syscall.Exec.
	methodSrc := []byte(`package security
import "syscall"
type helper struct{}
func (h *helper) MaybeRunLandlockHelper() {
	_ = syscall.Exec("/bin/sh", nil, nil)
}
func MaybeRunLandlockHelper() {
	_ = syscall.Exec("/bin/sh", nil, nil)
}
`)
	res2, err := scanSource("internal/security/landlock_linux.go", methodSrc, opts)
	if err != nil {
		t.Fatalf("scanSource method: %v", err)
	}
	if len(res2.violations) != 1 || res2.violations[0].Func != "helper.MaybeRunLandlockHelper" {
		t.Fatalf("expected 1 violation for (*helper).MaybeRunLandlockHelper, got %v", res2.violations)
	}
}

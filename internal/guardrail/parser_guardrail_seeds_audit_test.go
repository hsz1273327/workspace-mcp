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

	// Allowlisted syscall file calling syscall.ForkExec or syscall.StartProcess must be
	// rejected, including inside MaybeRunLandlockHelper (which only exempts syscall.Exec).
	syscallSrc := []byte(`package security
import "syscall"
func badSyscall() {
	_, _ = syscall.ForkExec("/bin/sh", nil, nil)
	_, _ = syscall.StartProcess("/bin/sh", nil, nil)
}
func MaybeRunLandlockHelper() {
	_, _ = syscall.ForkExec("/bin/sh", nil, nil)
	_, _ = syscall.StartProcess("/bin/sh", nil, nil)
}
`)
	res3, err := scanSource("internal/security/landlock_linux.go", syscallSrc, opts)
	if err != nil {
		t.Fatalf("scanSource syscall: %v", err)
	}
	if len(res3.violations) != 4 {
		t.Fatalf("expected 4 violations for syscall ForkExec/StartProcess, got %d: %v", len(res3.violations), res3.violations)
	}
}

func TestGitPlumbingAllowlistExactSubcommandAllowAndDeny(t *testing.T) {
	opts := scanOptions{
		gitAllowlist: map[allowKey]gitPlumbingAllowEntry{
			{File: "internal/subagent/review_git.go", Func: "Engine.collectFullRepoInventory"}: {
				subcommands: []string{"ls-files"},
				reason:      "tracked file inventory for full-repo review",
			},
		},
	}

	// Paired green: allowlisted function using its exact allowed subcommand + regular git commands.
	greenSrc := []byte(`package subagent
type Engine struct{}
func (e *Engine) collectFullRepoInventory() []string {
	return []string{"git", "ls-files", "-z", "status", "rev-parse"}
}
`)
	greenRes, err := scanSource("internal/subagent/review_git.go", greenSrc, opts)
	if err != nil {
		t.Fatalf("scanSource green: %v", err)
	}
	if len(greenRes.violations) != 0 {
		t.Fatalf("expected 0 violations for allowlisted ls-files, got %v", greenRes.violations)
	}
	if !greenRes.matchedGitAllow[allowKey{File: "internal/subagent/review_git.go", Func: "Engine.collectFullRepoInventory"}]["ls-files"] {
		t.Fatal("expected matchedGitAllow to record ls-files")
	}

	// Paired red: same allowlisted function using a non-allowlisted plumbing subcommand must fail.
	redSrc := []byte(`package subagent
type Engine struct{}
func (e *Engine) collectFullRepoInventory() []string {
	return []string{"git", "cat-file", "ls-tree"}
}
`)
	redRes, err := scanSource("internal/subagent/review_git.go", redSrc, opts)
	if err != nil {
		t.Fatalf("scanSource red: %v", err)
	}
	if len(redRes.violations) != 2 {
		t.Fatalf("expected 2 violations for non-allowlisted cat-file/ls-tree, got %d: %v", len(redRes.violations), redRes.violations)
	}
}

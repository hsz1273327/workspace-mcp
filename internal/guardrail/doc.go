// Package guardrail contains deterministic Go stdlib static guardrails enforced
// during `go test ./...`:
//   - Rule 1A (test-enforced import boundary): file-level import allowlist on
//     "os/exec", "syscall", and "golang.org/x/sys/unix" (plus os.StartProcess).
//   - Rules 1B, 2, 3 (best-effort regression lints): catch accidental banned git
//     plumbing literals, oversized byte state machines, and unannotated
//     hand-rolled standard-format parsers during normal development (not an
//     adversarial compiler/sandbox against intentionally obfuscated Go).
package guardrail

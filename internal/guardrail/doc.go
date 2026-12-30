// Package guardrail contains deterministic, allowlist-first Go stdlib AST checks
// enforced during `go test ./...` to prevent unallowlisted subprocess spawns,
// banned git plumbing CLI invocations, oversized byte state machines, and
// unannotated hand-rolled standard-format parsers.
package guardrail

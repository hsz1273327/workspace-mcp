package errcode

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestErrorAndCodeOf(t *testing.T) {
	root := errors.New("connection refused")
	err := Wrap(UpstreamUnreachable, "upstream host unreachable", root)

	if !errors.Is(err, root) {
		t.Fatalf("expected errors.Is to match wrapped cause")
	}
	wrapped := fmt.Errorf("outer: %w", err)
	code, ok := CodeOf(wrapped)
	if !ok || code != UpstreamUnreachable {
		t.Fatalf("CodeOf() = (%q, %v), want (%q, true)", code, ok, UpstreamUnreachable)
	}
	if _, ok := CodeOf(errors.New("plain")); ok {
		t.Fatalf("CodeOf(plain) unexpectedly succeeded")
	}
	if got := Newf(InvalidParams, "bad field %s", "url").Error(); got != "invalid_params: bad field url" {
		t.Fatalf("unexpected Error(): %q", got)
	}
	// Empty outer Code must unwrap to inner coded *Error.
	emptyOuter := Wrap("", "outer wrapper", Wrap(PolicyBlocked, "blocked", nil))
	if got, ok := CodeOf(emptyOuter); !ok || got != PolicyBlocked {
		t.Fatalf("CodeOf(emptyOuter) = (%q, %v), want (%q, true)", got, ok, PolicyBlocked)
	}
	if got, ok := CodeOf(New("", "no code")); ok || got != "" {
		t.Fatalf("CodeOf(empty only) = (%q, %v), want (\"\", false)", got, ok)
	}
	// Nil *Error receiver must fail safe.
	var nilErr *Error
	if nilErr.Error() != "" || nilErr.Unwrap() != nil {
		t.Fatalf("nil *Error methods did not fail safe")
	}
	// All() must return a fresh slice so caller mutation does not corrupt future calls.
	mut := All()
	mut[0] = "mutated"
	if All()[0] == "mutated" {
		t.Fatalf("All() did not return an isolated slice")
	}

	expected := []Code{
		UpstreamUnreachable,
		UpstreamTimeout,
		UpstreamError,
		ResponseTooLarge,
		RedirectBlocked,
		MissingSecretEnv,
		UnsupportedContentEncoding,
		UpstreamDecompressionFailed,
		ServerShuttingDown,
		RepoBusy,
		QueueFull,
		QueueTimeout,
		ExecTimeout,
		TaskKilled,
		InvalidParams,
		PolicyBlocked,
		ExecFailed,
		IsolationUnavailable,
		InvalidArtifact,
		PublishConflict,
	}
	gotAll := All()
	if len(gotAll) != len(expected) {
		t.Fatalf("len(All()) = %d, want %d", len(gotAll), len(expected))
	}
	all := make(map[Code]bool, len(gotAll))
	for _, c := range gotAll {
		if all[c] {
			t.Fatalf("All() contains duplicate code %q", c)
		}
		all[c] = true
	}
	for _, want := range expected {
		if !all[want] {
			t.Fatalf("All() missing expected code %q", want)
		}
		if got, ok := CodeOf(New(want, "static message")); !ok || got != want {
			t.Fatalf("CodeOf(%q) = (%q, %v), want (%q, true)", want, got, ok, want)
		}
	}
}

func TestAllMatchesDeclaredCodeConstants(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "errcode.go", nil, 0)
	if err != nil {
		t.Fatalf("parse errcode.go: %v", err)
	}
	var declared []string
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			ident, ok := vs.Type.(*ast.Ident)
			if !ok || ident.Name != "Code" {
				continue
			}
			for _, name := range vs.Names {
				declared = append(declared, name.Name)
			}
		}
	}
	all := All()
	if len(declared) != len(all) {
		t.Fatalf("declared Code constants (%d: %v) != len(All()) (%d)", len(declared), declared, len(all))
	}
	seen := make(map[Code]bool, len(all))
	for _, c := range all {
		if c == "" || seen[c] {
			t.Fatalf("invalid or duplicate code in All(): %q", c)
		}
		seen[c] = true
	}
}

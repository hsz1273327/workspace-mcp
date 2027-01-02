package errcode

import (
	"errors"
	"fmt"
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

	all := make(map[Code]bool, len(All()))
	for _, c := range All() {
		all[c] = true
	}
	for _, want := range []Code{PolicyBlocked, UpstreamError, RepoBusy, ExecTimeout, IsolationUnavailable} {
		if !all[want] {
			t.Fatalf("All() missing expected code %q", want)
		}
		got, ok := CodeOf(New(want, "static message"))
		if !ok || got != want {
			t.Fatalf("CodeOf(%q) = (%q, %v), want (%q, true)", want, got, ok, want)
		}
	}
}

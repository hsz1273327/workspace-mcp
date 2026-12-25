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
}

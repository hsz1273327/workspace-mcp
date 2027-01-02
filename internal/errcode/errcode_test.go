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

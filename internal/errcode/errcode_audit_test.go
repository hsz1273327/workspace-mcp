package errcode

import (
	"errors"
	"strings"
	"testing"
)

func TestErrorEdgeCasesAndNoCauseLeak(t *testing.T) {
	var nilErr *Error
	if got := nilErr.Error(); got != "" {
		t.Fatalf("nil Error() = %q, want empty", got)
	}
	if got := nilErr.Unwrap(); got != nil {
		t.Fatalf("nil Unwrap() = %v, want nil", got)
	}
	if _, ok := CodeOf(nil); ok {
		t.Fatalf("CodeOf(nil) = true, want false")
	}
	var typedNil error = nilErr
	if _, ok := CodeOf(typedNil); ok {
		t.Fatalf("CodeOf(typedNil) = true, want false")
	}
	if _, ok := CodeOf(&Error{Message: "no code"}); ok {
		t.Fatalf("CodeOf(empty code) = true, want false")
	}

	eNew := New(InvalidParams, "bad input")
	if eNew.Error() != "invalid_params: bad input" || eNew.Unwrap() != nil {
		t.Fatalf("New() unexpected: err=%q unwrap=%v", eNew.Error(), eNew.Unwrap())
	}

	rawSecret := errors.New("secret-token=sk-12345 /etc/shadow")
	wrapped := Wrap(UpstreamUnreachable, "", rawSecret)
	if strings.Contains(wrapped.Error(), "sk-12345") || strings.Contains(wrapped.Error(), "/etc/shadow") {
		t.Fatalf("cause-only Error() leaked raw cause: %q", wrapped.Error())
	}
	if wrapped.Error() != string(UpstreamUnreachable) {
		t.Fatalf("cause-only Error() = %q, want %q", wrapped.Error(), UpstreamUnreachable)
	}
	if !errors.Is(wrapped, rawSecret) {
		t.Fatalf("errors.Is failed on wrapped cause")
	}
}

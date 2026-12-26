package preview

import (
	"errors"
	"testing"
	"time"
)

func TestServiceRegisterRoutes(t *testing.T) {
	svc, err := NewService(Options{
		Store:         &memGalleryStore{items: make(map[string]Artifact)},
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    10 * time.Minute,
		MaxTTL:        time.Hour,
		MaxFileBytes:  1024 * 1024,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Nil registrar fails closed on both nil and non-nil receivers.
	if err := (*Service)(nil).RegisterRoutes(nil); err == nil {
		t.Fatalf("expected error for nil receiver with nil registrar")
	}
	if err := svc.RegisterRoutes(nil); err == nil {
		t.Fatalf("expected error for nil registrar")
	}

	// Nil receiver with non-nil registrar is a clean no-op.
	called := 0
	if err := (*Service)(nil).RegisterRoutes(func(RouteSpec) error {
		called++
		return nil
	}); err != nil || called != 0 {
		t.Fatalf("expected nil receiver no-op, got err=%v called=%d", err, called)
	}

	// Non-nil service emits SignedPublic spec with URLPathPrefix and non-nil Handler.
	var specs []RouteSpec
	if err := svc.RegisterRoutes(func(spec RouteSpec) error {
		specs = append(specs, spec)
		return nil
	}); err != nil {
		t.Fatalf("RegisterRoutes: %v", err)
	}
	if len(specs) != 1 {
		t.Fatalf("expected 1 RouteSpec, got %d", len(specs))
	}
	if specs[0].Pattern != URLPathPrefix || specs[0].Exposure != RouteExposureSignedPublic || specs[0].Handler == nil {
		t.Fatalf("unexpected RouteSpec: %+v", specs[0])
	}

	// Registrar error is propagated directly.
	sentinel := errors.New("register failed")
	if err := svc.RegisterRoutes(func(RouteSpec) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error propagation, got %v", err)
	}
}

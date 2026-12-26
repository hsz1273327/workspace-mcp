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
	want := []struct {
		pattern  string
		exposure RouteExposure
	}{
		{URLPathPrefix, RouteExposureSignedPublic},
		{View3DPathPrefix, RouteExposureSignedPublic},
		{AssetsPathPrefix, RouteExposurePublicAsset},
	}
	if len(specs) != len(want) {
		t.Fatalf("expected %d RouteSpecs, got %d", len(want), len(specs))
	}
	for i, w := range want {
		if specs[i].Pattern != w.pattern || specs[i].Exposure != w.exposure || specs[i].Handler == nil {
			t.Fatalf("spec[%d] = %+v, want pattern=%q exposure=%d non-nil handler", i, specs[i], w.pattern, w.exposure)
		}
	}

	// Registrar error is propagated directly.
	sentinel := errors.New("register failed")
	if err := svc.RegisterRoutes(func(RouteSpec) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error propagation, got %v", err)
	}
}

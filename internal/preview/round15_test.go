package preview

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestCreateGallerySharesSingleExpiryDeadline(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var tick atomic.Int64
	store := &memGalleryStore{items: make(map[string]Artifact)}
	svc, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    30 * time.Minute,
		MaxTTL:        2 * time.Hour,
		MaxFileBytes:  1024 * 1024,
		Now: func() time.Time {
			// Advance clock by 2 seconds on every call to simulate slow storage across items.
			step := tick.Add(1) - 1
			return base.Add(time.Duration(step) * 2 * time.Second)
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	res, err := svc.CreateGallery(context.Background(), "Shared Expiry", []GalleryItemInput{
		{Filename: "a.txt", Data: []byte("alpha"), Label: "A"},
		{Filename: "b.txt", Data: []byte("beta"), Label: "B"},
		{Filename: "c.txt", Data: []byte("gamma"), Label: "C"},
	}, 30*time.Second, "client-1")
	if err != nil {
		t.Fatalf("CreateGallery: %v", err)
	}

	galleryParsed, err := url.Parse(res.URL)
	if err != nil {
		t.Fatalf("parse gallery URL: %v", err)
	}
	galleryExp := galleryParsed.Query().Get("exp")
	if galleryExp == "" {
		t.Fatal("missing exp on gallery URL")
	}

	galleryArt, ok, err := store.Get(context.Background(), res.ID)
	if err != nil || !ok {
		t.Fatalf("get gallery artifact: ok=%v err=%v", ok, err)
	}

	for _, item := range res.Items {
		parsed, err := url.Parse(item.URL)
		if err != nil {
			t.Fatalf("parse item URL %q: %v", item.URL, err)
		}
		if got := parsed.Query().Get("exp"); got != galleryExp {
			t.Errorf("item %q exp=%q != gallery exp=%q", item.Filename, got, galleryExp)
		}
		art, ok, err := store.Get(context.Background(), item.ID)
		if err != nil || !ok {
			t.Fatalf("get item artifact %q: ok=%v err=%v", item.ID, ok, err)
		}
		if !art.ExpiresAt.Equal(galleryArt.ExpiresAt) {
			t.Errorf("item %q ExpiresAt=%v != gallery ExpiresAt=%v", item.Filename, art.ExpiresAt, galleryArt.ExpiresAt)
		}
	}
}

func TestCreateGalleryFailsClosedWhenTTLSpansPastDeadline(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var tick atomic.Int64
	store := &memGalleryStore{items: make(map[string]Artifact)}
	svc, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    30 * time.Minute,
		MaxTTL:        2 * time.Hour,
		MaxFileBytes:  1024 * 1024,
		Now: func() time.Time {
			// Advance clock by 2 seconds per call so a 1-second TTL expires before item 1 stores.
			step := tick.Add(1) - 1
			return base.Add(time.Duration(step) * 2 * time.Second)
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	_, err = svc.CreateGallery(context.Background(), "Expired Mid-Create", []GalleryItemInput{
		{Filename: "a.txt", Data: []byte("alpha")},
	}, time.Second, "client-1")
	if err == nil {
		t.Fatal("expected error when shared deadline expires before storage")
	}
	if len(store.items) != 0 {
		t.Fatalf("expected orphaned items cleaned up, remaining=%d", len(store.items))
	}
}

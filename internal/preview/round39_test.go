package preview

import (
	"context"
	"testing"
	"time"
)

// TestRound39TTLMaxClampAppliedAfterFloor verifies that both Create and CreateGallery
// never exceed configured MaxTTL even when MaxTTL is sub-second.
func TestRound39TTLMaxClampAppliedAfterFloor(t *testing.T) {
	store := &memGalleryStore{items: make(map[string]Artifact)}
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://preview.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    500 * time.Millisecond,
		MaxTTL:        500 * time.Millisecond,
		Now:           func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	res, err := svc.Create(context.Background(), "note.txt", []byte("hello"), 0, "c1", "test")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := store.items[res.ID].ExpiresAt.Sub(fixedNow); got > 500*time.Millisecond {
		t.Fatalf("Create TTL=%v exceeded MaxTTL=500ms", got)
	}

	gres, err := svc.CreateGallery(context.Background(), "Compare", []GalleryItemInput{
		{Filename: "a.txt", Data: []byte("aaa"), Source: "test"},
		{Filename: "b.txt", Data: []byte("bbb"), Source: "test"},
	}, 0, "c1")
	if err != nil {
		t.Fatalf("CreateGallery: %v", err)
	}
	if got := store.items[gres.Items[0].ID].ExpiresAt.Sub(fixedNow); got > 500*time.Millisecond {
		t.Fatalf("CreateGallery TTL=%v exceeded MaxTTL=500ms", got)
	}
}

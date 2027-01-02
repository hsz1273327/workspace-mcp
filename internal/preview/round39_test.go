package preview

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestRound39TTLMaxClampAppliedAfterFloor verifies that NewService rejects sub-second
// DefaultTTL/MaxTTL fail-closed (preventing immediately-expired Unix-second URLs) and
// that sub-second per-call TTLs floor to 1s and serve HTTP 200 immediately.
func TestRound39TTLMaxClampAppliedAfterFloor(t *testing.T) {
	store := &memGalleryStore{items: make(map[string]Artifact)}
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	if _, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://preview.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    500 * time.Millisecond,
		MaxTTL:        time.Minute,
		Now:           func() time.Time { return fixedNow },
	}); err == nil {
		t.Fatal("expected NewService to reject sub-second DefaultTTL")
	}
	if _, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://preview.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    time.Second,
		MaxTTL:        500 * time.Millisecond,
		Now:           func() time.Time { return fixedNow },
	}); err == nil {
		t.Fatal("expected NewService to reject sub-second MaxTTL")
	}

	svc, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://preview.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    time.Second,
		MaxTTL:        2 * time.Second,
		Now:           func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	res, err := svc.Create(context.Background(), "note.txt", []byte("hello"), 500*time.Millisecond, "c1", "test")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := store.items[res.ID].ExpiresAt.Sub(fixedNow); got != time.Second {
		t.Fatalf("Create TTL=%v, want 1s", got)
	}
	parsedURL, err := url.Parse(res.URL)
	if err != nil {
		t.Fatalf("parse signed URL: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, parsedURL.RequestURI(), nil)
	rec := httptest.NewRecorder()
	svc.HTTPHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("fresh signed URL returned HTTP %d, want 200", rec.Code)
	}

	gres, err := svc.CreateGallery(context.Background(), "Compare", []GalleryItemInput{
		{Filename: "a.txt", Data: []byte("aaa"), Source: "test"},
		{Filename: "b.txt", Data: []byte("bbb"), Source: "test"},
	}, 500*time.Millisecond, "c1")
	if err != nil {
		t.Fatalf("CreateGallery: %v", err)
	}
	if got := store.items[gres.Items[0].ID].ExpiresAt.Sub(fixedNow); got != time.Second {
		t.Fatalf("CreateGallery TTL=%v, want 1s", got)
	}
}

func TestNewRedisStoreRejectsQueryAndFragment(t *testing.T) {
	for _, raw := range []string{
		"redis://127.0.0.1:6379/0?skip_verify=true",
		"redis://127.0.0.1:6379/0?",
		"redis://127.0.0.1:6379/0#frag",
	} {
		_, err := NewRedisStore(RedisOptions{URL: raw})
		if err == nil || !strings.Contains(err.Error(), "query parameters or fragments") {
			t.Fatalf("NewRedisStore(%q) err=%v, want query/fragment rejection", raw, err)
		}
	}
	if _, err := NewRedisStore(RedisOptions{URL: "redis://127.0.0.1:6379/0"}); err != nil {
		t.Fatalf("NewRedisStore clean URL unexpectedly failed: %v", err)
	}
}

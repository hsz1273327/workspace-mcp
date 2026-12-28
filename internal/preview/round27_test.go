package preview

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestRound27RedisStoreEnforcesCustomBulkCap(t *testing.T) {
	mock := startMockRESPServer(t, "")
	store, err := NewRedisStore(RedisOptions{
		URL:               "redis://" + mock.addr(),
		MaxBulkReplyBytes: 512,
	})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	bigArt := Artifact{
		ID:       "big-1",
		Filename: "big.bin",
		MIMEType: "application/octet-stream",
		Size:     1024,
		Data:     bytes.Repeat([]byte("x"), 1024),
	}
	if err := store.Put(ctx, bigArt, time.Minute); err != nil {
		t.Fatalf("Put bigArt: %v", err)
	}
	if _, _, err := store.Get(ctx, bigArt.ID); err == nil || !strings.Contains(err.Error(), "exceeds safety cap 512") {
		t.Fatalf("expected custom bulk cap error, got %v", err)
	}

	smallStore, err := NewRedisStore(RedisOptions{
		URL:               "redis://" + mock.addr(),
		MaxBulkReplyBytes: 4096,
	})
	if err != nil {
		t.Fatalf("NewRedisStore smallStore: %v", err)
	}
	defer func() { _ = smallStore.Close() }()

	got, ok, err := smallStore.Get(ctx, bigArt.ID)
	if err != nil || !ok || len(got.Data) != 1024 {
		t.Fatalf("expected valid reply within custom cap, got len=%d ok=%v err=%v", len(got.Data), ok, err)
	}
}

func TestNewRedisStoreRejectsUnsupportedSchemesAndInvalidDB(t *testing.T) {
	for _, badURL := range []string{
		"unix:///tmp/redis.sock",
		"http://127.0.0.1:6379/0",
		"redis://127.0.0.1:6379/not-a-db",
		"redis://127.0.0.1:6379/-1",
		"redis://",
	} {
		if _, err := NewRedisStore(RedisOptions{URL: badURL}); err == nil {
			t.Fatalf("expected URL %q to be rejected", badURL)
		}
	}
}

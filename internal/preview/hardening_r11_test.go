package preview

import (
	"strings"
	"testing"
)

func TestNewService_EnforcesMinimumSigningSecretLength(t *testing.T) {
	mock := startMockRESPServer(t, "")
	store, err := NewRedisStore(RedisOptions{URL: "redis://" + mock.addr()})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	for _, bad := range []string{"short", strings.Repeat("a", 31)} {
		_, err := NewService(Options{
			Store:         store,
			PublicBaseURL: "https://mcp.example.com",
			SigningSecret: []byte(bad),
		})
		if err == nil {
			t.Fatalf("expected secret of length %d to be rejected", len(bad))
		}
	}

	if _, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte(strings.Repeat("k", 32)),
	}); err != nil {
		t.Fatalf("expected 32-byte secret to be accepted, got: %v", err)
	}
}

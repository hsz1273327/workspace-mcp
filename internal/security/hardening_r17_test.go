package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestJWKSRefreshCooldown_AppliesToKnownKidDuringOutage_R17(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "upstream jwks outage", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	now := time.Now()
	nowFn := func() time.Time { return now }

	t.Run("OAuthVerifier", func(t *testing.T) {
		hits.Store(0)
		v := &OAuthVerifier{
			client:  srv.Client(),
			jwksURL: srv.URL,
			opts: OAuthOptions{
				JWKSURL:             srv.URL,
				JWKSRefreshInterval: 5 * time.Minute,
			},
			keys:      map[string]any{"kid-known": "cached-key"},
			fetchedAt: now.Add(-6 * time.Minute), // expired (> 5m) but within maxStale (10m)
			nowFunc:   nowFn,
		}
		for i := 0; i < 10; i++ {
			key, err := v.getKey(context.Background(), "kid-known")
			if err != nil {
				t.Fatalf("call %d: expected stale fallback key during outage cooldown, got err: %v", i, err)
			}
			if key != "cached-key" {
				t.Fatalf("call %d: unexpected key %v", i, key)
			}
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("expected exactly 1 JWKS refresh attempt during cooldown, got %d", got)
		}
	})

	t.Run("CFJWTVerifier", func(t *testing.T) {
		hits.Store(0)
		v := &CFJWTVerifier{
			client:   srv.Client(),
			certsURL: srv.URL,
			opts: AuthOptions{
				JWKSRefreshInterval: 5 * time.Minute,
			},
			keys:      map[string]any{"kid-known": "cached-key"},
			fetchedAt: now.Add(-6 * time.Minute),
			nowFunc:   nowFn,
		}
		for i := 0; i < 10; i++ {
			key, err := v.getKey(context.Background(), "kid-known")
			if err != nil {
				t.Fatalf("call %d: expected stale fallback key during outage cooldown, got err: %v", i, err)
			}
			if key != "cached-key" {
				t.Fatalf("call %d: unexpected key %v", i, key)
			}
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("expected exactly 1 JWKS refresh attempt during cooldown, got %d", got)
		}
	})
}

func TestOutputProcessor_AddExactRedactEnvNamesConcurrentSafe_R17(t *testing.T) {
	p := NewOutputProcessor(t.TempDir(), 4096, nil)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			p.AddExactRedactEnvNames("CUSTOM_SECRET_A", "CUSTOM_SECRET_B")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = p.FilterEnv([]string{"PATH=/usr/bin", "CUSTOM_SECRET_A=123", "HOME=/root"})
		}
	}()
	wg.Wait()

	filtered := p.FilterEnv([]string{"PATH=/usr/bin", "CUSTOM_SECRET_A=123"})
	for _, e := range filtered {
		if e == "CUSTOM_SECRET_A=123" {
			t.Fatal("expected CUSTOM_SECRET_A to be stripped")
		}
	}
}

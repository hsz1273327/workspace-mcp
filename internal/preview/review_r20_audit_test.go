package preview

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestRedisStore_AbortsImmediatelyOnContextCancel_R20(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		close(accepted)
		defer func() { _ = conn.Close() }()
		// Stall without sending any RESP reply until test finishes.
		<-time.After(10 * time.Second)
	}()

	store, err := NewRedisStore(RedisOptions{
		URL:         "redis://" + ln.Addr().String(),
		DialTimeout: 2 * time.Second,
		IOTimeout:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-accepted
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	err = store.Ping(ctx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from stalled Redis PING, got err=%v (elapsed=%v)", err, elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected Redis PING to abort immediately on ctx cancel, took %v", elapsed)
	}
}

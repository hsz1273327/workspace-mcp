package preview

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestRedisStore_AbortsImmediatelyOnContextCancel_R20(t *testing.T) {
	for _, tc := range []struct {
		name        string
		withTimeout bool
	}{
		{name: "cancel_only", withTimeout: false},
		{name: "with_timeout_early_cancel", withTimeout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()

			accepted := make(chan struct{})
			connClosed := make(chan struct{})
			go func() {
				defer close(connClosed)
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				close(accepted)
				defer func() { _ = conn.Close() }()
				// Drain until client closes the aborted socket (no reply sent).
				buf := make([]byte, 256)
				for {
					if _, rerr := conn.Read(buf); rerr != nil {
						return
					}
				}
			}()

			store, err := NewRedisStore(RedisOptions{
				URL:         "redis://" + ln.Addr().String(),
				DialTimeout: 2 * time.Second,
				IOTimeout:   10 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewRedisStore: %v", err)
			}
			defer func() { _ = store.Close() }()

			var ctx context.Context
			var cancel context.CancelFunc
			if tc.withTimeout {
				ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
			} else {
				ctx, cancel = context.WithCancel(context.Background())
			}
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
			select {
			case <-connClosed:
			case <-time.After(2 * time.Second):
				t.Fatal("expected aborted Redis socket to close promptly without lingering")
			}
		})
	}
}

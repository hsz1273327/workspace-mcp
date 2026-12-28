package preview

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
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

func TestRedisStore_CancelAfterPoolWarmupRecoversCleanly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var stallNext atomic.Bool
	stalled := make(chan struct{}, 1)
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					args, rerr := readRESPArray(r)
					if rerr != nil || len(args) == 0 {
						return
					}
					switch strings.ToUpper(string(args[0])) {
					case "PING":
						if stallNext.CompareAndSwap(true, false) {
							select {
							case stalled <- struct{}{}:
							default:
							}
							// Wait until client closes the canceled socket.
							_, _ = io.Copy(io.Discard, c)
							return
						}
						if _, werr := io.WriteString(c, "+PONG\r\n"); werr != nil {
							return
						}
					default:
						if _, werr := io.WriteString(c, "-ERR unsupported\r\n"); werr != nil {
							return
						}
					}
				}
			}(conn)
		}
	}()

	store, err := NewRedisStore(RedisOptions{
		URL:         "redis://" + ln.Addr().String(),
		DialTimeout: 2 * time.Second,
		IOTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Warm up a pooled connection.
	if err := store.Ping(context.Background()); err != nil {
		t.Fatalf("warmup Ping: %v", err)
	}

	// Cancel a stalled request on the warmed slot.
	stallNext.Store(true)
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		<-stalled
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	if err := store.Ping(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on stalled Ping, got %v", err)
	}

	// Subsequent Ping must succeed without hitting a closed pooled socket.
	if err := store.Ping(context.Background()); err != nil {
		t.Fatalf("expected recovery Ping to succeed after cancel, got %v", err)
	}
}

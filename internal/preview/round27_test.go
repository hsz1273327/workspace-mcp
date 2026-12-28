package preview

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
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

func TestRound27RedisStoreRejectsOversizedDeclaredLengthBeforeAllocating(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		r := bufio.NewReader(conn)
		_, _ = readRESPArray(r)
		// Advertise a 1 TB bulk reply without sending any body bytes.
		_, _ = io.WriteString(conn, "$999999999999\r\n")
		time.Sleep(2 * time.Second)
	}()

	store, err := NewRedisStore(RedisOptions{
		URL:               "redis://" + ln.Addr().String(),
		MaxBulkReplyBytes: 512,
		IOTimeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	start := time.Now()
	_, _, err = store.Get(context.Background(), "huge-declared")
	if err == nil || !strings.Contains(err.Error(), "exceeds safety cap 512") {
		t.Fatalf("expected pre-allocation safety cap error, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("expected immediate rejection before reading body, took %v", time.Since(start))
	}
}

func TestRound27BoundedRedisConnValidatesArraysAndSplitHeaders(t *testing.T) {
	t.Run("oversized_array_count", func(t *testing.T) {
		bc := newBoundedRedisConn(nil, 512, nil)
		err := bc.observeReplyBytes([]byte("*999999999999\r\n"))
		if err == nil || !strings.Contains(err.Error(), "RESP array count") {
			t.Fatalf("expected oversized array count error, got %v", err)
		}
	})

	t.Run("oversized_bulk_inside_txpipeline_exec", func(t *testing.T) {
		bc := newBoundedRedisConn(nil, 512, nil)
		stream := []byte("+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n+OK\r\n$999999999999\r\n")
		err := bc.observeReplyBytes(stream)
		if err == nil || !strings.Contains(err.Error(), "exceeds safety cap 512") {
			t.Fatalf("expected oversized bulk length error inside EXEC array, got %v", err)
		}
	})

	t.Run("header_split_byte_by_byte", func(t *testing.T) {
		bc := newBoundedRedisConn(nil, 512, nil)
		chunks := []byte("+OK\r\n*2\r\n+OK\r\n$999999999999\r\n")
		var gotErr error
		for i := range chunks {
			if err := bc.observeReplyBytes(chunks[i : i+1]); err != nil {
				gotErr = err
				break
			}
		}
		if gotErr == nil || !strings.Contains(gotErr.Error(), "exceeds safety cap 512") {
			t.Fatalf("expected split-header safety cap error, got %v", gotErr)
		}
	})

	t.Run("valid_txpipeline_and_next_bulk_reply", func(t *testing.T) {
		bc := newBoundedRedisConn(nil, 512, nil)
		tx := []byte("+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n+OK\r\n:42\r\n")
		if err := bc.observeReplyBytes(tx); err != nil {
			t.Fatalf("unexpected error on valid TxPipeline reply: %v", err)
		}
		validBulk := []byte("$5\r\nhello\r\n")
		if err := bc.observeReplyBytes(validBulk); err != nil {
			t.Fatalf("unexpected error on valid bulk reply: %v", err)
		}
	})

	t.Run("cumulative_declared_bulk_length_in_array", func(t *testing.T) {
		// Use a cap larger than maxRESPLineBytes so two max-size bulks exceed maxTopLevelBytes.
		const capBytes = 128 * 1024
		bc := newBoundedRedisConn(nil, capBytes, nil)
		var buf bytes.Buffer
		buf.WriteString("*2\r\n$131072\r\n")
		buf.Write(bytes.Repeat([]byte("a"), capBytes))
		buf.WriteString("\r\n$131072\r\n")
		err := bc.observeReplyBytes(buf.Bytes())
		if err == nil || !strings.Contains(err.Error(), "cumulative reply length exceeds safety cap") {
			t.Fatalf("expected cumulative declared bulk cap error, got %v", err)
		}
	})

	t.Run("excessive_array_nesting_depth", func(t *testing.T) {
		bc := newBoundedRedisConn(nil, 512, nil)
		nested := strings.Repeat("*1\r\n", maxRESPArrayDepth+1)
		err := bc.observeReplyBytes([]byte(nested))
		if err == nil || !strings.Contains(err.Error(), "nesting depth") {
			t.Fatalf("expected nesting depth error, got %v", err)
		}
	})
}

package preview

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// mockRESPServer is a lightweight in-process RESP2 server for unit testing RedisStore.
type mockRESPServer struct {
	ln       net.Listener
	password string

	mu    sync.Mutex
	store map[string][]byte
	ttls  map[string]int
	db    int
}

func startMockRESPServer(t *testing.T, password string) *mockRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock redis: %v", err)
	}
	srv := &mockRESPServer{
		ln:       ln,
		password: password,
		store:    make(map[string][]byte),
		ttls:     make(map[string]int),
	}
	go srv.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func (m *mockRESPServer) addr() string {
	return m.ln.Addr().String()
}

func (m *mockRESPServer) serve() {
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handleConn(conn)
	}
}

func (m *mockRESPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	authed := m.password == ""
	inMulti := false
	var multiQueue [][][]byte
	execOne := func(args [][]byte) string {
		cmd := strings.ToUpper(string(args[0]))
		switch cmd {
		case "AUTH":
			provided := string(args[len(args)-1])
			if m.password != "" && provided != m.password {
				return "-WRONGPASS invalid password\r\n"
			}
			authed = true
			return "+OK\r\n"
		case "SELECT":
			if !authed {
				return "-NOAUTH Authentication required\r\n"
			}
			if len(args) >= 2 {
				if idx, convErr := strconv.Atoi(string(args[1])); convErr == nil {
					m.mu.Lock()
					m.db = idx
					m.mu.Unlock()
				}
			}
			return "+OK\r\n"
		case "PING":
			if !authed {
				return "-NOAUTH Authentication required\r\n"
			}
			return "+PONG\r\n"
		case "SET":
			if !authed {
				return "-NOAUTH Authentication required\r\n"
			}
			if len(args) < 3 {
				return "-ERR wrong number of arguments\r\n"
			}
			key := string(args[1])
			val := append([]byte(nil), args[2]...)
			ttlSec := 0
			if len(args) >= 5 && strings.EqualFold(string(args[3]), "EX") {
				ttlSec, _ = strconv.Atoi(string(args[4]))
			}
			m.mu.Lock()
			m.store[key] = val
			m.ttls[key] = ttlSec
			m.mu.Unlock()
			return "+OK\r\n"
		case "APPEND":
			if !authed {
				return "-NOAUTH Authentication required\r\n"
			}
			if len(args) < 3 {
				return "-ERR wrong number of arguments\r\n"
			}
			key := string(args[1])
			m.mu.Lock()
			m.store[key] = append(m.store[key], args[2]...)
			newLen := len(m.store[key])
			m.mu.Unlock()
			return fmt.Sprintf(":%d\r\n", newLen)
		case "EVAL":
			if !authed {
				return "-NOAUTH Authentication required\r\n"
			}
			// EVAL script numkeys key header data ttlSec
			if len(args) < 7 {
				return "-ERR wrong number of arguments\r\n"
			}
			key := string(args[3])
			ttlSec, _ := strconv.Atoi(string(args[6]))
			combined := make([]byte, 0, len(args[4])+len(args[5]))
			combined = append(combined, args[4]...)
			combined = append(combined, args[5]...)
			m.mu.Lock()
			m.store[key] = combined
			m.ttls[key] = ttlSec
			m.mu.Unlock()
			return "+OK\r\n"
		case "GET":
			if !authed {
				return "-NOAUTH Authentication required\r\n"
			}
			if len(args) < 2 {
				return "-ERR wrong number of arguments\r\n"
			}
			m.mu.Lock()
			val, ok := m.store[string(args[1])]
			m.mu.Unlock()
			if !ok {
				return "$-1\r\n"
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), string(val))
		case "DEL":
			if !authed {
				return "-NOAUTH Authentication required\r\n"
			}
			if len(args) < 2 {
				return "-ERR wrong number of arguments\r\n"
			}
			m.mu.Lock()
			key := string(args[1])
			_, existed := m.store[key]
			delete(m.store, key)
			delete(m.ttls, key)
			m.mu.Unlock()
			if existed {
				return ":1\r\n"
			}
			return ":0\r\n"
		default:
			return "-ERR unknown command\r\n"
		}
	}
	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(string(args[0]))
		switch cmd {
		case "MULTI":
			if !authed {
				_, _ = io.WriteString(conn, "-NOAUTH Authentication required\r\n")
				continue
			}
			inMulti = true
			multiQueue = nil
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "EXEC":
			if !inMulti {
				_, _ = io.WriteString(conn, "-ERR EXEC without MULTI\r\n")
				continue
			}
			inMulti = false
			var sb strings.Builder
			fmt.Fprintf(&sb, "*%d\r\n", len(multiQueue))
			for _, queued := range multiQueue {
				sb.WriteString(execOne(queued))
			}
			multiQueue = nil
			_, _ = io.WriteString(conn, sb.String())
		default:
			if inMulti {
				multiQueue = append(multiQueue, args)
				_, _ = io.WriteString(conn, "+QUEUED\r\n")
				continue
			}
			_, _ = io.WriteString(conn, execOne(args))
		}
	}
}

func readMockRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(line, "\r\n"), nil
}

func readRESPArray(r *bufio.Reader) ([][]byte, error) {
	line, err := readMockRESPLine(r)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected RESP array, got %q", line)
	}
	count, err := strconv.Atoi(line[1:])
	if err != nil || count < 0 {
		return nil, fmt.Errorf("invalid RESP array count %q", line)
	}
	args := make([][]byte, count)
	for i := 0; i < count; i++ {
		hdr, err := readMockRESPLine(r)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(hdr, "$") {
			return nil, fmt.Errorf("expected bulk string, got %q", hdr)
		}
		n, err := strconv.Atoi(hdr[1:])
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid bulk length %q", hdr)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = buf[:n]
	}
	return args, nil
}

func TestRedisStorePingPutGetWithAuthAndDB(t *testing.T) {
	mock := startMockRESPServer(t, "s3cr3t")

	store, err := NewRedisStore(RedisOptions{
		URL:       "redis://" + mock.addr() + "/2",
		Password:  "s3cr3t",
		KeyPrefix: "test:preview:",
	})
	if err != nil {
		t.Fatalf("NewRedisStore failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	mock.mu.Lock()
	selectedDB := mock.db
	mock.mu.Unlock()
	if selectedDB != 2 {
		t.Fatalf("expected SELECT db 2, got %d", selectedDB)
	}

	binaryData := []byte{0x4d, 0x54, 0x68, 0x64, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0xff, 0xfe}
	now := time.Date(2026, 12, 9, 5, 0, 0, 0, time.UTC)
	art := Artifact{
		ID:        "0123456789abcdef0123456789abcdef",
		Filename:  "demo.mid",
		MIMEType:  "audio/midi",
		Size:      int64(len(binaryData)),
		CreatedAt: now,
		ExpiresAt: now.Add(30 * time.Minute),
		Data:      binaryData,
	}

	if err := store.Put(ctx, art, 30*time.Minute); err != nil {
		t.Fatalf("Put failed: %v", err)
	}

	mock.mu.Lock()
	gotTTL := mock.ttls["test:preview:"+art.ID]
	mock.mu.Unlock()
	if gotTTL != 1800 {
		t.Fatalf("expected EX 1800, got %d", gotTTL)
	}

	got, found, err := store.Get(ctx, art.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if !found {
		t.Fatal("expected artifact to be found")
	}
	if got.Filename != "demo.mid" || got.MIMEType != "audio/midi" || !bytes.Equal(got.Data, binaryData) {
		t.Fatalf("artifact mismatch: got %+v", got)
	}

	_, found, err = store.Get(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("Get missing failed: %v", err)
	}
	if found {
		t.Fatal("expected missing key to return found=false")
	}
}

func TestRedisStoreAuthFailure(t *testing.T) {
	mock := startMockRESPServer(t, "correct-pass")
	store, err := NewRedisStore(RedisOptions{
		URL:      "redis://" + mock.addr(),
		Password: "wrong-pass",
	})
	if err != nil {
		t.Fatalf("NewRedisStore failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Ping(context.Background()); err == nil {
		t.Fatal("expected auth failure, got nil")
	}
}

func TestServiceCreateServeRangeAndSecurityHeaders(t *testing.T) {
	mock := startMockRESPServer(t, "")
	store, err := NewRedisStore(RedisOptions{URL: "redis://" + mock.addr()})
	if err != nil {
		t.Fatalf("NewRedisStore failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	now := time.Date(2026, 12, 9, 5, 0, 0, 0, time.UTC)
	svc, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("unit-test-preview-signing-secret-32b"),
		DefaultTTL:    30 * time.Minute,
		MaxTTL:        2 * time.Hour,
		MaxFileBytes:  1024,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	audioBytes := []byte("0123456789abcdefghij")
	res, err := svc.Create(context.Background(), "bgm_test.mp3", audioBytes, 15*time.Minute, "gemini-web", "container")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if !res.Inline || res.MIMEType != "audio/mpeg" || res.TTLSeconds != 900 {
		t.Fatalf("unexpected CreateResult: %+v", res)
	}
	if !strings.HasPrefix(res.URL, "https://mcp.example.com/preview/") {
		t.Fatalf("unexpected preview URL: %s", res.URL)
	}

	handler := svc.HTTPHandler()

	// 1. Valid Range request (206 Partial Content for browser audio scrubbing).
	pathAndQuery := strings.TrimPrefix(res.URL, "https://mcp.example.com")
	req := httptest.NewRequest(http.MethodGet, pathAndQuery, nil)
	req.Header.Set("Range", "bytes=0-9")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "0123456789" {
		t.Fatalf("unexpected range body %q", rec.Body.String())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff header, got %q", got)
	}
	if got := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(got, "inline;") {
		t.Fatalf("expected inline Content-Disposition for mp3, got %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "sandbox") {
		t.Fatalf("expected sandboxed CSP header, got %q", got)
	}

	// 2. Tampered signature -> 403 Forbidden.
	tampered := httptest.NewRequest(http.MethodGet, pathAndQuery+"0", nil)
	tamperedRec := httptest.NewRecorder()
	handler.ServeHTTP(tamperedRec, tampered)
	if tamperedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tampered sig, got %d", tamperedRec.Code)
	}

	// 3. HTML/SVG upload -> forced attachment + application/octet-stream (anti-XSS).
	htmlRes, err := svc.Create(context.Background(), "evil.html", []byte("<script>alert(1)</script>"), 0, "gemini-web", "workspace")
	if err != nil {
		t.Fatalf("Create html failed: %v", err)
	}
	if htmlRes.Inline {
		t.Fatal("expected html preview to have Inline=false")
	}
	htmlReq := httptest.NewRequest(http.MethodGet, strings.TrimPrefix(htmlRes.URL, "https://mcp.example.com"), nil)
	htmlRec := httptest.NewRecorder()
	handler.ServeHTTP(htmlRec, htmlReq)
	if htmlRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for html download, got %d", htmlRec.Code)
	}
	if got := htmlRec.Header().Get("Content-Disposition"); !strings.HasPrefix(got, "attachment;") {
		t.Fatalf("expected attachment disposition for html, got %q", got)
	}
	if got := htmlRec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("expected application/octet-stream for html, got %q", got)
	}

	// 4. Expired link -> 410 Gone.
	now = now.Add(20 * time.Minute)
	expReq := httptest.NewRequest(http.MethodGet, pathAndQuery, nil)
	expRec := httptest.NewRecorder()
	handler.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for expired link, got %d", expRec.Code)
	}

	// 5. Oversized file -> rejected.
	if _, err := svc.Create(context.Background(), "big.bin", bytes.Repeat([]byte("a"), 1025), 0, "gemini-web", "workspace"); err == nil {
		t.Fatal("expected oversized file error, got nil")
	}
}

func TestSanitizeFilenamePreservesValidUTF8(t *testing.T) {
	longCJK := strings.Repeat("中文", 80) + ".png"
	got := sanitizeFilename(longCJK)
	if len(got) > 128 {
		t.Fatalf("expected sanitized length <= 128, got %d (%q)", len(got), got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("expected valid UTF-8 after truncation, got %q", got)
	}
	if !strings.HasSuffix(got, ".png") {
		t.Fatalf("expected .png suffix preserved, got %q", got)
	}
}

func TestRedisStoreDeleteSuccessAndIdempotent(t *testing.T) {
	mock := startMockRESPServer(t, "")
	store, err := NewRedisStore(RedisOptions{
		URL:       "redis://" + mock.addr(),
		KeyPrefix: "test:del:",
	})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	art := Artifact{ID: "abc123", Filename: "a.txt", MIMEType: "text/plain", Size: 2, Data: []byte("hi")}
	if err := store.Put(ctx, art, 1500*time.Millisecond); err != nil {
		t.Fatalf("Put: %v", err)
	}
	mock.mu.Lock()
	gotTTL := mock.ttls["test:del:abc123"]
	mock.mu.Unlock()
	if gotTTL != 2 {
		t.Fatalf("expected rounded-up EX=2 for 1.5s TTL, got %d", gotTTL)
	}
	if err := store.Delete(ctx, "abc123"); err != nil {
		t.Fatalf("Delete existing: %v", err)
	}
	if _, found, err := store.Get(ctx, "abc123"); err != nil || found {
		t.Fatalf("expected deleted artifact missing, got found=%v err=%v", found, err)
	}
	if err := store.Delete(ctx, "abc123"); err != nil {
		t.Fatalf("idempotent Delete missing: %v", err)
	}
}

func TestCeilTTLSeconds(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want int64
	}{
		{-time.Second, 1},
		{0, 1},
		{10 * time.Millisecond, 1},
		{time.Second, 1},
		{1001 * time.Millisecond, 2},
		{2999 * time.Millisecond, 3},
		{3 * time.Second, 3},
	}
	for _, tc := range cases {
		if got := ceilTTLSeconds(tc.in); got != tc.want {
			t.Fatalf("ceilTTLSeconds(%v) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestHTTPHandlerReturns503WhenReadSlotsSaturated(t *testing.T) {
	store := &memGalleryStore{items: make(map[string]Artifact)}
	svc, err := NewService(Options{
		Store:              store,
		PublicBaseURL:      "https://mcp.example.com",
		SigningSecret:      []byte("0123456789abcdef0123456789abcdef"),
		MaxConcurrentReads: 1,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	res, err := svc.Create(context.Background(), "hello.txt", []byte("hello"), time.Minute, "c1", "test")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	gal, err := svc.CreateGallery(context.Background(), "g", []GalleryItemInput{
		{Filename: "a.txt", Data: []byte("a")},
	}, time.Minute, "c1")
	if err != nil {
		t.Fatalf("CreateGallery: %v", err)
	}

	handler := svc.HTTPHandler()
	// Sequential requests exceeding MaxConcurrentReads (1) must succeed, proving slot release.
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, res.URL, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("sequential request %d expected 200 OK, got %d", i+1, rec.Code)
		}
	}

	// Saturate the single read slot: both single artifact and gallery reads must fail fast with 503.
	svc.readSlots <- struct{}{}
	defer func() { <-svc.readSlots }()

	for name, targetURL := range map[string]string{
		"artifact": res.URL,
		"gallery":  gal.URL,
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, targetURL, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s expected 503 when saturated, got %d", name, rec.Code)
		}
		if rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("%s expected Retry-After: 1, got %q", name, rec.Header().Get("Retry-After"))
		}
	}
}

package preview

import (
	"context"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestBoundedRedisConnSplitBulkRead(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()

	bc := newBoundedRedisConn(c1, 64, nil)
	defer func() { _ = bc.Close() }()

	go func() {
		// Write two RESP replies split across small writes.
		payload := "$11\r\nhello world\r\n+OK\r\n"
		for i := 0; i < len(payload); i += 3 {
			end := i + 3
			if end > len(payload) {
				end = len(payload)
			}
			_, _ = c2.Write([]byte(payload[i:end]))
		}
		_ = c2.Close()
	}()

	var got []byte
	buf := make([]byte, 4)
	for {
		n, err := bc.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("unexpected error reading split bulk reply: %v", err)
		}
	}
	if string(got) != "$11\r\nhello world\r\n+OK\r\n" {
		t.Fatalf("unexpected split bulk output: %q", string(got))
	}
}

func TestSanitizeFilenameAndGalleryLabelRejectBidiControls(t *testing.T) {
	// U+202E RIGHT-TO-LEFT OVERRIDE, U+200F RLM, U+2028 LINE SEPARATOR.
	gotFile := sanitizeFilename("report\u202egnp.exe")
	if strings.ContainsAny(gotFile, "\u202e\u200f\u2028") {
		t.Fatalf("sanitizeFilename kept bidi control rune: %q", gotFile)
	}
	gotLabel := sanitizeGalleryLabel("ok\u202e\u200fline1\u2028line2")
	if strings.ContainsAny(gotLabel, "\u202e\u200f\u2028") {
		t.Fatalf("sanitizeGalleryLabel kept bidi/line-sep rune: %q", gotLabel)
	}
	if gotLabel != "okline1 line2" {
		t.Fatalf("unexpected sanitized gallery label: %q", gotLabel)
	}
}

func TestRedisStoreWithSlotReleasesOnPanic(t *testing.T) {
	srv := startMockRESPServer(t, "")
	store, err := NewRedisStore(RedisOptions{
		URL:         "redis://" + srv.addr() + "/0",
		DialTimeout: time.Second,
		IOTimeout:   time.Second,
	})
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	func() {
		defer func() { _ = recover() }()
		_ = store.withSlot(context.Background(), func(_ *redis.Client) error {
			panic("simulated panic inside withSlot")
		})
	}()

	if err := store.Ping(context.Background()); err != nil {
		t.Fatalf("Ping after withSlot panic failed: %v", err)
	}
}

func TestServeView3DModelIgnoresForgedStoredMIMEType(t *testing.T) {
	svc := &Service{publicBaseURL: "https://example.test"}
	art := Artifact{
		ID:        "0123456789abcdef0123456789abcdef",
		Filename:  "mesh.obj",
		MIMEType:  "text/html; charset=utf-8",
		Data:      []byte("v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n"),
		CreatedAt: time.Now(),
	}
	req := httptest.NewRequest("GET", "/preview/view3d/"+art.ID+"/model", nil)
	rec := httptest.NewRecorder()
	svc.serveView3DModel(rec, req, art, "mesh.obj")
	if got := rec.Header().Get("Content-Type"); got != "model/obj" {
		t.Fatalf("Content-Type = %q, want model/obj", got)
	}
}

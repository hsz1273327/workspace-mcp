package preview

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type memGalleryStore struct {
	items     map[string]Artifact
	failPutAt int
	putCount  int
}

func (m *memGalleryStore) Ping(_ context.Context) error { return nil }
func (m *memGalleryStore) Put(_ context.Context, art Artifact, _ time.Duration) error {
	m.putCount++
	if m.failPutAt > 0 && m.putCount == m.failPutAt {
		return errors.New("injected put failure")
	}
	m.items[art.ID] = art
	return nil
}
func (m *memGalleryStore) Get(_ context.Context, id string) (Artifact, bool, error) {
	art, ok := m.items[id]
	return art, ok, nil
}
func (m *memGalleryStore) Delete(_ context.Context, id string) error {
	delete(m.items, id)
	return nil
}

func TestGalleryCreateServeXSSCSPDownloadTamperAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	store := &memGalleryStore{items: make(map[string]Artifact)}
	svc, err := NewService(Options{
		Store:         store,
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    30 * time.Minute,
		MaxTTL:        2 * time.Hour,
		MaxFileBytes:  1024 * 1024,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	pngMagic := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde")
	wavMagic := []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00")

	res, err := svc.CreateGallery(context.Background(), `Compare <script>alert(1)</script>`, []GalleryItemInput{
		{Filename: "frame.png", Label: `<b>Shot A</b>`, Data: pngMagic, Source: "workspace"},
		{Filename: "sfx.wav", Label: "Audio B", Data: wavMagic, Source: "workspace"},
		{Filename: "notes.txt", Label: "Log C", Data: []byte("plain log\n"), Source: "workspace"},
	}, 10*time.Minute, "dev-1")
	if err != nil {
		t.Fatalf("CreateGallery: %v", err)
	}
	if res.ItemCount != 3 || len(res.Items) != 3 {
		t.Fatalf("unexpected gallery result: %+v", res)
	}

	handler := svc.HTTPHandler()
	parsedURL, _ := url.Parse(res.URL)

	// 1. Valid signed gallery request returns escaped HTML + strict CSP + nosniff.
	req := httptest.NewRequest(http.MethodGet, parsedURL.RequestURI(), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for gallery, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotCSP := rec.Header().Get("Content-Security-Policy"); gotCSP != GalleryCSP {
		t.Fatalf("unexpected CSP header: %q", gotCSP)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") || strings.Contains(body, "<b>Shot A</b>") {
		t.Fatalf("unescaped HTML detected in gallery response:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(body, "<img ") || !strings.Contains(body, "<audio ") {
		t.Fatalf("expected escaped title + img + audio tags in gallery HTML:\n%s", body)
	}

	// 2. Download link forces Content-Disposition: attachment.
	dlURL, _ := url.Parse(res.Items[0].DownloadURL)
	dlReq := httptest.NewRequest(http.MethodGet, dlURL.RequestURI(), nil)
	dlRec := httptest.NewRecorder()
	handler.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || !strings.HasPrefix(dlRec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("expected 200 attachment for download link, got %d cd=%q", dlRec.Code, dlRec.Header().Get("Content-Disposition"))
	}

	// 3. Tampered signature -> 403 Forbidden.
	tampered := strings.Replace(parsedURL.RequestURI(), "sig=", "sig=deadbeef", 1)
	tRec := httptest.NewRecorder()
	handler.ServeHTTP(tRec, httptest.NewRequest(http.MethodGet, tampered, nil))
	if tRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tampered gallery signature, got %d", tRec.Code)
	}

	// 4. Expired gallery -> 410 Gone.
	now = now.Add(15 * time.Minute)
	eRec := httptest.NewRecorder()
	handler.ServeHTTP(eRec, httptest.NewRequest(http.MethodGet, parsedURL.RequestURI(), nil))
	if eRec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for expired gallery, got %d", eRec.Code)
	}

	// 5. Exceeding MaxGalleryItems rejected.
	tooMany := make([]GalleryItemInput, MaxGalleryItems+1)
	for i := range tooMany {
		tooMany[i] = GalleryItemInput{Filename: "a.txt", Data: []byte("x")}
	}
	if _, err := svc.CreateGallery(context.Background(), "too many", tooMany, 5*time.Minute, "dev-1"); err == nil {
		t.Fatal("expected error when exceeding MaxGalleryItems")
	}
}

func TestCreateGalleryCleansUpOrphansOnFailure(t *testing.T) {
	newSvc := func(store *memGalleryStore) *Service {
		t.Helper()
		svc, err := NewService(Options{
			Store:         store,
			PublicBaseURL: "https://mcp.example.com",
			SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
			DefaultTTL:    30 * time.Minute,
			MaxTTL:        2 * time.Hour,
			MaxFileBytes:  16,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		return svc
	}

	t.Run("later item exceeds max file bytes", func(t *testing.T) {
		store := &memGalleryStore{items: make(map[string]Artifact)}
		svc := newSvc(store)
		_, err := svc.CreateGallery(context.Background(), "partial", []GalleryItemInput{
			{Filename: "ok.txt", Data: []byte("small")},
			{Filename: "too-big.txt", Data: []byte("this payload exceeds 16 bytes")},
		}, 5*time.Minute, "dev-1")
		if err == nil {
			t.Fatal("expected error when second item exceeds MaxFileBytes")
		}
		if len(store.items) != 0 {
			t.Fatalf("expected orphaned item artifacts to be deleted, remaining: %d", len(store.items))
		}
	})

	t.Run("second item store put failure", func(t *testing.T) {
		// Item 1 succeeds (put 1), item 2 fails (put 2) -> item 1 must be deleted.
		store := &memGalleryStore{items: make(map[string]Artifact), failPutAt: 2}
		svc := newSvc(store)
		_, err := svc.CreateGallery(context.Background(), "item-fail", []GalleryItemInput{
			{Filename: "a.txt", Data: []byte("a")},
			{Filename: "b.txt", Data: []byte("b")},
		}, 5*time.Minute, "dev-1")
		if err == nil {
			t.Fatal("expected error when second item Put fails")
		}
		if len(store.items) != 0 {
			t.Fatalf("expected item 1 orphan to be deleted on item 2 failure, remaining: %d", len(store.items))
		}
	})

	t.Run("manifest store put failure", func(t *testing.T) {
		// 2 items succeed (puts 1 & 2), manifest Put (put 3) fails.
		store := &memGalleryStore{items: make(map[string]Artifact), failPutAt: 3}
		svc := newSvc(store)
		_, err := svc.CreateGallery(context.Background(), "manifest-fail", []GalleryItemInput{
			{Filename: "a.txt", Data: []byte("a")},
			{Filename: "b.txt", Data: []byte("b")},
		}, 5*time.Minute, "dev-1")
		if err == nil {
			t.Fatal("expected error when manifest Put fails")
		}
		if len(store.items) != 0 {
			t.Fatalf("expected orphaned item artifacts to be deleted on manifest failure, remaining: %d", len(store.items))
		}
	})
}

func TestRenderGalleryHTMLPrefixesIconsWithBasePath(t *testing.T) {
	manifest := galleryManifest{
		Title:     "Prefixed",
		ExpiresAt: "2026-12-23T17:00:00Z",
		Items: []GalleryItemResult{
			{
				Label:       "Shot",
				Filename:    "a.png",
				MIMEType:    "image/png",
				Kind:        "image",
				Size:        10,
				URL:         "https://example.com/mcp/preview/0123456789abcdef0123456789abcdef?exp=1&sig=a",
				DownloadURL: "https://example.com/mcp/preview/0123456789abcdef0123456789abcdef?exp=1&sig=a&download=1",
			},
		},
	}
	got := renderGalleryHTML(manifest, "https://example.com/mcp")
	for _, want := range []string{
		`href="/mcp/icon.svg"`,
		`href="/mcp/icon.png"`,
		`href="/mcp/favicon.ico"`,
		`href="/mcp/apple-touch-icon.png"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected prefixed icon href %s in HTML:\n%s", want, got)
		}
	}
}

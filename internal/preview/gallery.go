package preview

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

const (
	// MaxGalleryItems bounds the number of artifacts allowed in a single comparison gallery.
	MaxGalleryItems = 20
	// GalleryMIMEType is the internal Store marker for signed static comparison gallery manifests.
	GalleryMIMEType = "application/vnd.workspace-mcp.gallery+json"
	// GalleryCSP is a strict zero-script, zero-CDN CSP allowing only same-origin media/images and inline styles.
	GalleryCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; media-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// GalleryItemInput supplies one artifact to include in a multi-artifact comparison gallery.
type GalleryItemInput struct {
	Filename string
	Label    string
	Data     []byte
	Source   string
}

// GalleryItemResult describes one stored artifact inside a comparison gallery.
type GalleryItemResult struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Filename    string `json:"filename"`
	MIMEType    string `json:"mime_type"`
	Kind        string `json:"kind"` // "image", "audio", "video", "model3d", or "other"
	Size        int64  `json:"size"`
	URL         string `json:"url"`
	DownloadURL string `json:"download_url"`
	ViewerURL   string `json:"viewer_url,omitempty"`
}

// GalleryCreateResult describes a newly created signed multi-artifact comparison gallery.
type GalleryCreateResult struct {
	ID         string              `json:"id"`
	URL        string              `json:"url"`
	Title      string              `json:"title"`
	ItemCount  int                 `json:"item_count"`
	TotalBytes int64               `json:"total_bytes"`
	Items      []GalleryItemResult `json:"items"`
	ExpiresAt  string              `json:"expires_at"`
	TTLSeconds int64               `json:"ttl_seconds"`
}

type galleryManifest struct {
	Title     string              `json:"title"`
	CreatedAt string              `json:"created_at"`
	ExpiresAt string              `json:"expires_at"`
	Items     []GalleryItemResult `json:"items"`
}

// MaxGalleryTotalBytes returns the maximum combined payload size for a gallery (4x MaxFileBytes, capped at 200 MiB).
func (s *Service) MaxGalleryTotalBytes() int64 {
	limit := s.maxFileBytes * 4
	const hardCap = 200 * 1024 * 1024
	if limit > hardCap || limit <= 0 {
		return hardCap
	}
	return limit
}

// CreateGallery stores up to MaxGalleryItems static artifacts and a signed manifest in Store,
// returning a single short-lived HMAC-signed HTTPS URL rendering a zero-CDN comparison gallery.
func (s *Service) CreateGallery(ctx context.Context, title string, items []GalleryItemInput, ttl time.Duration, clientID string) (GalleryCreateResult, error) {
	if len(items) == 0 {
		return GalleryCreateResult{}, errcode.New(errcode.InvalidParams, "gallery requires at least one artifact")
	}
	if len(items) > MaxGalleryItems {
		return GalleryCreateResult{}, errcode.New(errcode.InvalidParams, fmt.Sprintf("gallery has %d items, exceeding maximum of %d", len(items), MaxGalleryItems))
	}

	maxTotal := s.MaxGalleryTotalBytes()
	var totalBytes int64
	for i, it := range items {
		if len(it.Data) == 0 {
			return GalleryCreateResult{}, errcode.New(errcode.InvalidParams, fmt.Sprintf("gallery item %d (%q) is empty", i+1, it.Filename))
		}
		if int64(len(it.Data)) > s.maxFileBytes {
			return GalleryCreateResult{}, errcode.New(errcode.InvalidParams, fmt.Sprintf("gallery item %d (%q) size %d exceeds maximum allowed %d bytes", i+1, it.Filename, len(it.Data), s.maxFileBytes))
		}
		totalBytes += int64(len(it.Data))
		if totalBytes > maxTotal {
			return GalleryCreateResult{}, errcode.New(errcode.InvalidParams, fmt.Sprintf("gallery total size %d exceeds maximum allowed %d bytes", totalBytes, maxTotal))
		}
	}

	effectiveTTL := ttl
	if effectiveTTL <= 0 {
		effectiveTTL = s.defaultTTL
	}
	if effectiveTTL < time.Second {
		effectiveTTL = time.Second
	}
	//Why: Clamp to s.maxTTL after applying the 1s floor so gallery links/storage never exceed preview.max_ttl.
	if effectiveTTL > s.maxTTL {
		effectiveTTL = s.maxTTL
	}

	galleryTitle := sanitizeGalleryLabel(title)
	if galleryTitle == "" {
		galleryTitle = "Artifact Comparison Gallery"
	}

	now := s.nowFn().UTC()
	expiresAt := now.Add(effectiveTTL)

	storedItems := make([]GalleryItemResult, 0, len(items))
	cleanupStored := func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, stored := range storedItems {
			if delErr := s.store.Delete(cleanCtx, stored.ID); delErr != nil {
				slog.Warn("failed to clean up orphaned preview gallery artifact", "id", stored.ID, "error", delErr)
			}
		}
	}
	for _, it := range items {
		created, err := s.createWithDeadline(ctx, it.Filename, it.Data, now, expiresAt, clientID, it.Source)
		if err != nil {
			cleanupStored()
			return GalleryCreateResult{}, err
		}
		label := sanitizeGalleryLabel(it.Label)
		if label == "" {
			label = created.Filename
		}
		kind := classifyGalleryKind(created.MIMEType, created.Inline, created.ViewerURL)
		// Build relative same-origin URLs for the HTML page, and keep full public URLs in JSON response.
		dlURL := created.URL + "&download=1"
		storedItems = append(storedItems, GalleryItemResult{
			ID:          created.ID,
			Label:       label,
			Filename:    created.Filename,
			MIMEType:    created.MIMEType,
			Kind:        kind,
			Size:        created.Size,
			URL:         created.URL,
			DownloadURL: dlURL,
			ViewerURL:   created.ViewerURL,
		})
	}

	manifest := galleryManifest{
		Title:     galleryTitle,
		CreatedAt: now.Format(time.RFC3339),
		ExpiresAt: expiresAt.Format(time.RFC3339),
		Items:     storedItems,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		cleanupStored()
		return GalleryCreateResult{}, fmt.Errorf("marshal gallery manifest: %w", err)
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		cleanupStored()
		return GalleryCreateResult{}, fmt.Errorf("generate gallery id: %w", err)
	}
	galleryID := hex.EncodeToString(idBytes)

	manifestTTL := expiresAt.Sub(s.nowFn().UTC())
	if manifestTTL <= 0 {
		cleanupStored()
		return GalleryCreateResult{}, errors.New("preview gallery TTL expired before manifest storage")
	}

	art := Artifact{
		ID:        galleryID,
		Filename:  "gallery.json",
		MIMEType:  GalleryMIMEType,
		Size:      int64(len(manifestBytes)),
		CreatedAt: now,
		ExpiresAt: expiresAt,
		Data:      manifestBytes,
	}
	if err := s.store.Put(ctx, art, manifestTTL); err != nil {
		cleanupStored()
		return GalleryCreateResult{}, fmt.Errorf("store gallery manifest: %w", err)
	}

	expUnix := expiresAt.Unix()
	sig := s.sign(galleryID, expUnix)
	galleryURL := fmt.Sprintf("%s%s%s?exp=%d&sig=%s", s.publicBaseURL, URLPathPrefix, galleryID, expUnix, sig)

	slog.Info("created ephemeral preview gallery",
		"id", galleryID,
		"client_id", clientID,
		"item_count", len(storedItems),
		"total_bytes", totalBytes,
		"ttl_seconds", ceilTTLSeconds(effectiveTTL),
	)

	return GalleryCreateResult{
		ID:         galleryID,
		URL:        galleryURL,
		Title:      galleryTitle,
		ItemCount:  len(storedItems),
		TotalBytes: totalBytes,
		Items:      storedItems,
		ExpiresAt:  expiresAt.Format(time.RFC3339),
		TTLSeconds: ceilTTLSeconds(effectiveTTL),
	}, nil
}

func (s *Service) serveGalleryHTML(w http.ResponseWriter, r *http.Request, art Artifact) {
	var manifest galleryManifest
	if err := json.Unmarshal(art.Data, &manifest); err != nil {
		http.Error(w, "invalid gallery manifest", http.StatusInternalServerError)
		return
	}

	pageHTML := renderGalleryHTML(manifest, s.publicBaseURL)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", GalleryCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(pageHTML))
	}
}

func renderGalleryHTML(m galleryManifest, publicBaseURL string) string {
	baseTrim := strings.TrimRight(publicBaseURL, "/")
	var originPrefix, basePath string
	if parsedBase, err := url.Parse(baseTrim); err == nil {
		if parsedBase.Scheme != "" && parsedBase.Host != "" {
			originPrefix = parsedBase.Scheme + "://" + parsedBase.Host
		}
		basePath = strings.TrimRight(parsedBase.Path, "/")
	}
	iconHref := func(name string) string {
		return html.EscapeString(basePath + name)
	}

	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
	fmt.Fprintf(&b, "<link rel=\"icon\" type=\"image/svg+xml\" href=\"%s\">", iconHref("/icon.svg"))
	fmt.Fprintf(&b, "<link rel=\"icon\" type=\"image/png\" sizes=\"128x128\" href=\"%s\">", iconHref("/icon.png"))
	fmt.Fprintf(&b, "<link rel=\"shortcut icon\" href=\"%s\">", iconHref("/favicon.ico"))
	fmt.Fprintf(&b, "<link rel=\"apple-touch-icon\" href=\"%s\">", iconHref("/apple-touch-icon.png"))
	b.WriteString("<title>")
	b.WriteString(html.EscapeString(m.Title))
	b.WriteString("</title><style>")
	b.WriteString("body{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:16px;background:#0f172a;color:#e2e8f0}")
	b.WriteString("header{margin-bottom:16px;border-bottom:1px solid #334155;padding-bottom:12px}")
	b.WriteString("h1{margin:0 0 6px;font-size:1.25rem}.meta{font-size:.85rem;color:#94a3b8}")
	b.WriteString(".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}")
	b.WriteString(".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;display:flex;flex-direction:column;gap:10px}")
	b.WriteString(".card-head{display:flex;justify-content:space-between;align-items:baseline;gap:8px}")
	b.WriteString(".label{font-weight:600;word-break:break-word}.mime{font-size:.75rem;color:#94a3b8}")
	b.WriteString(".media img,.media video{width:100%;max-height:420px;object-fit:contain;background:#020617;border-radius:6px}")
	b.WriteString(".media audio{width:100%}")
	b.WriteString(".actions{display:flex;gap:12px;font-size:.85rem}.actions a{color:#38bdf8;text-decoration:none}.actions a:hover{text-decoration:underline}")
	b.WriteString("</style></head><body><header><h1>")
	b.WriteString(html.EscapeString(m.Title))
	b.WriteString("</h1><div class=\"meta\">")
	fmt.Fprintf(&b, "%d items &middot; expires %s", len(m.Items), html.EscapeString(m.ExpiresAt))
	b.WriteString("</div></header><main class=\"grid\">")

	toSameOrigin := func(u string) string {
		if originPrefix != "" && baseTrim != "" && strings.HasPrefix(u, baseTrim+"/") {
			return strings.TrimPrefix(u, originPrefix)
		}
		return u
	}

	for _, it := range m.Items {
		itemHref := html.EscapeString(toSameOrigin(it.URL))
		dlHref := html.EscapeString(toSameOrigin(it.DownloadURL))
		labelEsc := html.EscapeString(it.Label)
		fileEsc := html.EscapeString(it.Filename)
		mimeEsc := html.EscapeString(it.MIMEType)

		b.WriteString("<article class=\"card\"><div class=\"card-head\"><span class=\"label\">")
		b.WriteString(labelEsc)
		b.WriteString("</span><span class=\"mime\">")
		fmt.Fprintf(&b, "%s &middot; %s", mimeEsc, formatBytesShort(it.Size))
		b.WriteString("</span></div><div class=\"media\">")

		switch it.Kind {
		case "image":
			fmt.Fprintf(&b, `<a href="%s" target="_blank" rel="noopener noreferrer"><img src="%s" alt="%s" loading="lazy"></a>`, itemHref, itemHref, labelEsc)
		case "audio":
			fmt.Fprintf(&b, `<audio controls preload="metadata" src="%s"></audio>`, itemHref)
		case "video":
			fmt.Fprintf(&b, `<video controls preload="metadata" src="%s"></video>`, itemHref)
		case "model3d":
			if it.ViewerURL != "" {
				viewerHref := html.EscapeString(toSameOrigin(it.ViewerURL))
				fmt.Fprintf(&b, `<div class="meta">%s &middot; <a href="%s" target="_blank" rel="noopener noreferrer">Open 3D Viewer</a></div>`, fileEsc, viewerHref)
			} else {
				fmt.Fprintf(&b, `<div class="meta">%s</div>`, fileEsc)
			}
		default:
			fmt.Fprintf(&b, `<div class="meta">%s</div>`, fileEsc)
		}

		b.WriteString("</div><div class=\"actions\">")
		fmt.Fprintf(&b, `<a href="%s" target="_blank" rel="noopener noreferrer">Open</a>`, itemHref)
		fmt.Fprintf(&b, `<a href="%s" download="%s">Download</a>`, dlHref, fileEsc)
		if it.ViewerURL != "" {
			viewerHref := html.EscapeString(toSameOrigin(it.ViewerURL))
			fmt.Fprintf(&b, `<a href="%s" target="_blank" rel="noopener noreferrer">3D Viewer</a>`, viewerHref)
		}
		b.WriteString("</div></article>")
	}

	b.WriteString("</main></body></html>")
	return b.String()
}

func classifyGalleryKind(mimeType string, inline bool, viewerURL string) string {
	if viewerURL != "" {
		return "model3d"
	}
	if !inline {
		return "other"
	}
	lower := strings.ToLower(strings.TrimSpace(mimeType))
	switch {
	case strings.HasPrefix(lower, "image/"):
		return "image"
	case strings.HasPrefix(lower, "audio/"):
		return "audio"
	case strings.HasPrefix(lower, "video/"):
		return "video"
	default:
		return "other"
	}
}

func sanitizeGalleryLabel(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r):
			b.WriteByte(' ')
		case r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r):
			// Strip control, bidi/format (Cf), surrogate (Cs), and invalid UTF-8 runes.
			continue
		default:
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	if runes := []rune(s); len(runes) > 120 {
		s = string(runes[:120])
	}
	return s
}

func formatBytesShort(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

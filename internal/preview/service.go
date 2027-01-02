package preview

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/model3d"
	"github.com/hsz1273327/workspace-mcp/internal/netguard"
)

const (
	// URLPathPrefix is the HTTP route prefix mounted for ephemeral preview links.
	URLPathPrefix = "/preview/"

	defaultTTL          = 30 * time.Minute
	defaultMaxTTL       = 2 * time.Hour
	defaultMaxFileBytes = 50 * 1024 * 1024
	//Why: Intentionally fixed default (8) in v0.5.4 release gate to bound peak read memory
	// without expanding PreviewConfig schema during final audit.
	defaultMaxConcurrentReads = 8
)

// RouteExposure declares the authentication and CSRF exposure tier for a preview HTTP route.
// Zero value (RouteExposureUnknown) is rejected fail-closed by the HTTP route registrar.
type RouteExposure int

const (
	RouteExposureUnknown       RouteExposure = 0
	RouteExposureSignedPublic  RouteExposure = 1
	RouteExposurePublicAsset   RouteExposure = 2
	RouteExposureAuthenticated RouteExposure = 3
)

// RouteSpec describes a single HTTP route owned by preview.Service.
type RouteSpec struct {
	Pattern  string
	Exposure RouteExposure
	Handler  http.Handler
}

// Options configures the ephemeral preview Service.
type Options struct {
	Store              Store
	PublicBaseURL      string
	SigningSecret      []byte
	DefaultTTL         time.Duration
	MaxTTL             time.Duration
	MaxFileBytes       int64
	MaxConcurrentReads int
	Now                func() time.Time
}

// CreateResult describes a newly created signed ephemeral preview link.
type CreateResult struct {
	ID         string `json:"id"`
	URL        string `json:"url"`
	ViewerURL  string `json:"viewer_url,omitempty"`
	Filename   string `json:"filename"`
	MIMEType   string `json:"mime_type"`
	Size       int64  `json:"size"`
	Inline     bool   `json:"inline"`
	ExpiresAt  string `json:"expires_at"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

// Service creates HMAC-signed ephemeral preview links backed by Store and serves them
// over HTTP with strict anti-XSS headers and native Range support.
type Service struct {
	store         Store
	publicBaseURL string
	signingSecret []byte
	defaultTTL    time.Duration
	maxTTL        time.Duration
	maxFileBytes  int64
	readSlots     chan struct{}
	nowFn         func() time.Time
}

// NewService constructs a validated preview Service.
func NewService(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("preview store is required")
	}
	rawBase := strings.TrimSpace(opts.PublicBaseURL)
	if rawBase == "" {
		return nil, errors.New("preview public_base_url is required")
	}
	//Why: Validate and normalize publicBaseURL via netguard.ViewerBase so it is guaranteed
	// CSP-safe (no whitespace, delimiters, query/fragment, or non-loopback http) before embedding in CSP headers.
	publicBase, err := netguard.ViewerBase(rawBase)
	if err != nil {
		return nil, fmt.Errorf("invalid preview public_base_url: %w", err)
	}
	const minSigningSecretBytes = 32
	secret := make([]byte, len(opts.SigningSecret))
	copy(secret, opts.SigningSecret)
	if len(secret) == 0 {
		secret = make([]byte, minSigningSecretBytes)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generate ephemeral preview signing secret: %w", err)
		}
		slog.Warn("preview signing secret not configured; using ephemeral in-memory secret (links will invalidate on restart)")
	} else if len(secret) < minSigningSecretBytes {
		return nil, fmt.Errorf("preview signing secret must be at least %d bytes (got %d)", minSigningSecretBytes, len(secret))
	}

	defTTL := opts.DefaultTTL
	if defTTL == 0 {
		defTTL = defaultTTL
	} else if defTTL < time.Second {
		return nil, errors.New("preview default_ttl must be at least 1s")
	}
	maxTTL := opts.MaxTTL
	if maxTTL == 0 {
		maxTTL = defaultMaxTTL
	} else if maxTTL < time.Second {
		return nil, errors.New("preview max_ttl must be at least 1s")
	}
	if opts.DefaultTTL < 0 || opts.MaxTTL < 0 {
		return nil, errors.New("preview default_ttl and max_ttl must not be negative")
	}
	if defTTL > maxTTL {
		defTTL = maxTTL
	}
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileBytes
	}
	maxReads := opts.MaxConcurrentReads
	if maxReads <= 0 {
		maxReads = defaultMaxConcurrentReads
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		store:         opts.Store,
		publicBaseURL: publicBase,
		signingSecret: secret,
		defaultTTL:    defTTL,
		maxTTL:        maxTTL,
		maxFileBytes:  maxBytes,
		readSlots:     make(chan struct{}, maxReads),
		nowFn:         nowFn,
	}, nil
}

// MaxFileBytes returns the configured per-file size limit in bytes.
func (s *Service) MaxFileBytes() int64 {
	return s.maxFileBytes
}

// Ping checks connectivity to the backing preview Store.
func (s *Service) Ping(ctx context.Context) error {
	return s.store.Ping(ctx)
}

// Close releases resources held by the backing Store if it implements io.Closer.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	if closer, ok := s.store.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// RegisterRoutes invokes register for each HTTP route owned by this preview Service.
//
// Why: Exposing RouteExposure/RouteSpec keeps internal/preview free of internal/security
// imports while allowing internal/mcp to mount all preview routes through its single
// centralized registerRoute auth/CSRF pipeline.
func (s *Service) RegisterRoutes(register func(RouteSpec) error) error {
	if register == nil {
		return errors.New("preview route registrar is required")
	}
	if s == nil {
		return nil
	}
	routes := []RouteSpec{
		{
			Pattern:  URLPathPrefix,
			Exposure: RouteExposureSignedPublic,
			Handler:  s.HTTPHandler(),
		},
		{
			Pattern:  View3DPathPrefix,
			Exposure: RouteExposureSignedPublic,
			Handler:  s.View3DHandler(),
		},
		{
			Pattern:  AssetsPathPrefix,
			Exposure: RouteExposurePublicAsset,
			Handler:  s.AssetsHandler(),
		},
	}
	for _, spec := range routes {
		if err := register(spec); err != nil {
			return err
		}
	}
	return nil
}

// Create stores data in the backing Store with a bounded TTL and returns a signed preview URL.
func (s *Service) Create(ctx context.Context, filename string, data []byte, ttl time.Duration, clientID, source string) (CreateResult, error) {
	effectiveTTL := ttl
	if effectiveTTL <= 0 {
		effectiveTTL = s.defaultTTL
	}
	if effectiveTTL < time.Second {
		effectiveTTL = time.Second
	}
	//Why: Clamp to s.maxTTL after applying the 1s floor so links/storage never exceed preview.max_ttl.
	if effectiveTTL > s.maxTTL {
		effectiveTTL = s.maxTTL
	}

	now := s.nowFn().UTC()
	return s.createWithDeadline(ctx, filename, data, now, now.Add(effectiveTTL), clientID, source)
}

func (s *Service) createWithDeadline(ctx context.Context, filename string, data []byte, createdAt, expiresAt time.Time, clientID, source string) (CreateResult, error) {
	if len(data) == 0 {
		return CreateResult{}, errcode.New(errcode.InvalidParams, "preview file is empty")
	}
	if int64(len(data)) > s.maxFileBytes {
		return CreateResult{}, errcode.New(errcode.InvalidParams, fmt.Sprintf("preview file size %d exceeds maximum allowed %d bytes", len(data), s.maxFileBytes))
	}

	remaining := expiresAt.Sub(s.nowFn().UTC())
	if remaining <= 0 {
		return CreateResult{}, errors.New("preview artifact TTL expired before storage")
	}
	effectiveTTL := expiresAt.Sub(createdAt)

	safeName := sanitizeFilename(filename)
	mimeType := detectSafeMIME(safeName, data)
	inline := isSafeInlineMIME(safeName, mimeType)

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return CreateResult{}, fmt.Errorf("generate preview id: %w", err)
	}
	id := hex.EncodeToString(idBytes)

	art := Artifact{
		ID:        id,
		Filename:  safeName,
		MIMEType:  mimeType,
		Size:      int64(len(data)),
		CreatedAt: createdAt,
		ExpiresAt: expiresAt,
		Data:      data,
	}
	if err := s.store.Put(ctx, art, remaining); err != nil {
		return CreateResult{}, fmt.Errorf("store preview artifact: %w", err)
	}

	expUnix := expiresAt.Unix()
	sig := s.sign(id, expUnix)
	previewURL := fmt.Sprintf("%s%s%s?exp=%d&sig=%s", s.publicBaseURL, URLPathPrefix, id, expUnix, sig)
	var viewerURL string
	//Why: Populate viewer_url only after backing storage succeeds and only for self-contained
	// 3D formats supported by the zero-CDN embedded viewer (rejecting external URIs/WASM/mtllib/.blend).
	if model3d.IsViewerSupported(safeName) && model3d.ValidateSelfContained(safeName, data) == nil {
		viewerURL = s.buildView3DURL(id, expUnix)
	}

	slog.Info("created ephemeral preview link",
		"id", id,
		"client_id", clientID,
		"source", source,
		"filename", safeName,
		"mime_type", mimeType,
		"size_bytes", len(data),
		"inline", inline,
		"ttl_seconds", ceilTTLSeconds(effectiveTTL),
	)

	return CreateResult{
		ID:         id,
		URL:        previewURL,
		ViewerURL:  viewerURL,
		Filename:   safeName,
		MIMEType:   mimeType,
		Size:       int64(len(data)),
		Inline:     inline,
		ExpiresAt:  expiresAt.Format(time.RFC3339),
		TTLSeconds: ceilTTLSeconds(effectiveTTL),
	}, nil
}

// HTTPHandler serves signed ephemeral preview links at /preview/<id>?exp=<unix>&sig=<hex>.
func (s *Service) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		id := strings.TrimPrefix(r.URL.Path, URLPathPrefix)
		if !isValidPreviewID(id) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		q := r.URL.Query()
		expRaw := strings.TrimSpace(q.Get("exp"))
		sigRaw := strings.TrimSpace(q.Get("sig"))
		expUnix, err := strconv.ParseInt(expRaw, 10, 64)
		if err != nil || expUnix <= 0 || sigRaw == "" {
			http.Error(w, "forbidden: invalid preview signature", http.StatusForbidden)
			return
		}
		if !s.verify(id, expUnix, sigRaw) {
			http.Error(w, "forbidden: invalid preview signature", http.StatusForbidden)
			return
		}
		//Why: Match standard exclusive expiry semantics so links expire at now >= exp.
		if s.nowFn().UTC().Unix() >= expUnix {
			http.Error(w, "preview link expired", http.StatusGone)
			return
		}

		//Why: Bound concurrent full-artifact reads in memory so unauthenticated signed URLs
		// or Range scrubs cannot exhaust the server's memory budget under burst traffic.
		if s.readSlots != nil {
			select {
			case s.readSlots <- struct{}{}:
				defer func() { <-s.readSlots }()
			default:
				w.Header().Set("Retry-After", "1")
				http.Error(w, "preview service busy, retry shortly", http.StatusServiceUnavailable)
				return
			}
		}

		art, found, err := s.store.Get(r.Context(), id)
		if err != nil {
			slog.Error("failed to fetch preview artifact from store", "id", id, "error", err)
			http.Error(w, "preview storage unavailable", http.StatusBadGateway)
			return
		}
		if !found {
			http.Error(w, "preview artifact not found or expired", http.StatusNotFound)
			return
		}

		if art.MIMEType == GalleryMIMEType {
			s.serveGalleryHTML(w, r, art)
			return
		}

		safeName := sanitizeFilename(art.Filename)
		mimeType := art.MIMEType
		if strings.TrimSpace(mimeType) == "" {
			mimeType = detectSafeMIME(safeName, art.Data)
		}
		disposition := "attachment"
		if q.Get("download") != "1" && isSafeInlineMIME(safeName, mimeType) {
			disposition = "inline"
		}

		// Strict anti-XSS headers because preview links share the origin with built-in OAuth.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; media-src 'self'; img-src 'self'; style-src 'none'; script-src 'none'; object-src 'none'; frame-ancestors 'none'; sandbox")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", mimeType)
		cd := mime.FormatMediaType(disposition, map[string]string{"filename": safeName})
		if cd == "" {
			cd = fmt.Sprintf(`%s; filename="artifact.bin"`, disposition)
		}
		w.Header().Set("Content-Disposition", cd)

		// http.ServeContent natively supports Range (206 Partial Content) for audio/video scrubbing.
		http.ServeContent(w, r, safeName, art.CreatedAt, bytes.NewReader(art.Data))
	})
}

func (s *Service) sign(id string, expUnix int64) string {
	mac := hmac.New(sha256.New, s.signingSecret)
	_, _ = fmt.Fprintf(mac, "%s:%d", id, expUnix)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Service) verify(id string, expUnix int64, providedHex string) bool {
	provided, err := hex.DecodeString(providedHex)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, s.signingSecret)
	_, _ = fmt.Fprintf(mac, "%s:%d", id, expUnix)
	expected := mac.Sum(nil)
	return hmac.Equal(expected, provided)
}

func isValidPreviewID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func sanitizeFilename(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == "/" {
		return "artifact.bin"
	}
	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		if r == utf8.RuneError || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) ||
			r == '"' || r == '\\' || r == '/' || r == ';' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" || out == "." || out == ".." {
		return "artifact.bin"
	}
	if len(out) > 128 {
		ext := filepath.Ext(out)
		if len(ext) > 16 {
			ext = ""
		}
		cut := 128 - len(ext)
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut] + ext
	}
	return out
}

func detectSafeMIME(filename string, data []byte) string {
	if m, ok := model3d.DetectMIME(filename); ok {
		return m
	}
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".mid", ".midi":
		return "audio/midi"
	case ".mp3":
		return "audio/mpeg"
	case ".wav":
		return "audio/wav"
	case ".ogg", ".oga":
		return "audio/ogg"
	case ".flac":
		return "audio/flac"
	case ".m4a":
		return "audio/mp4"
	case ".aac":
		return "audio/aac"
	case ".mp4":
		return "video/mp4"
	case ".webm":
		return "video/webm"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	case ".pdf":
		return "application/pdf"
	case ".txt", ".log", ".md", ".csv", ".json", ".yaml", ".yml":
		return "text/plain; charset=utf-8"
	case ".html", ".htm", ".xhtml", ".svg", ".js", ".mjs", ".xml":
		return "application/octet-stream"
	}
	detected := http.DetectContentType(data)
	base := strings.ToLower(strings.TrimSpace(strings.Split(detected, ";")[0]))
	if base == "text/html" || base == "image/svg+xml" || base == "application/xml" || base == "text/xml" {
		return "application/octet-stream"
	}
	return detected
}

func isSafeInlineMIME(filename, mimeType string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".html", ".htm", ".xhtml", ".svg", ".js", ".mjs", ".xml", ".swf":
		return false
	}
	base := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	switch base {
	case "audio/mpeg", "audio/wav", "audio/x-wav", "audio/ogg", "audio/flac", "audio/mp4", "audio/aac", "audio/webm",
		"video/mp4", "video/webm",
		"image/png", "image/jpeg", "image/webp", "image/gif",
		"application/pdf",
		"text/plain":
		return true
	default:
		return false
	}
}

package preview

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/model3d"
)

const (
	// View3DPathPrefix is the HTTP route prefix for the signed zero-CDN 3D model viewer
	// (/preview/view3d/<id>) and its raw model endpoint (/preview/view3d/<id>/model).
	View3DPathPrefix = "/preview/view3d/"
	// AssetsPathPrefix is the HTTP route prefix for embedded static 3D viewer JS/CSS assets.
	AssetsPathPrefix = "/preview/assets/"

	//Why: Domain-separate view3d HMACs ("view3d:<id>:<exp>") from raw /preview/<id> HMACs
	// ("<id>:<exp>") so signatures cannot be replayed across security boundaries.
	view3DSignDomain = "view3d"
)

//go:embed assets/viewer3d.css assets/viewer3d_parsers.js assets/viewer3d.js
var viewer3DAssetsFS embed.FS

var viewer3DAssetMIME = map[string]string{
	"viewer3d.css":        "text/css; charset=utf-8",
	"viewer3d_parsers.js": "application/javascript; charset=utf-8",
	"viewer3d.js":         "application/javascript; charset=utf-8",
}

func (s *Service) signView3D(id string, expUnix int64) string {
	mac := hmac.New(sha256.New, s.signingSecret)
	_, _ = fmt.Fprintf(mac, "%s:%s:%d", view3DSignDomain, id, expUnix)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Service) verifyView3D(id string, expUnix int64, providedHex string) bool {
	provided, err := hex.DecodeString(providedHex)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, s.signingSecret)
	_, _ = fmt.Fprintf(mac, "%s:%s:%d", view3DSignDomain, id, expUnix)
	expected := mac.Sum(nil)
	return hmac.Equal(expected, provided)
}

func (s *Service) buildView3DURL(id string, expUnix int64) string {
	sig := s.signView3D(id, expUnix)
	return fmt.Sprintf("%s%s%s?exp=%d&sig=%s", s.publicBaseURL, View3DPathPrefix, id, expUnix, sig)
}

func (s *Service) buildView3DCSP() string {
	//Why: Sandbox removes same-origin privileges (opaque origin) so the viewer cannot access
	// OAuth/Dashboard cookies or DOM; allow-scripts + allow-downloads and strict base-scoped
	// script/style/connect directives enforce zero-CDN, zero-WASM, zero-Worker execution.
	base := s.publicBaseURL
	return fmt.Sprintf(
		"sandbox allow-scripts allow-downloads; default-src 'none'; script-src %s/preview/assets/; style-src %s/preview/assets/; connect-src %s/preview/view3d/; img-src data: blob: %s/preview/assets/; object-src 'none'; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
		base, base, base, base,
	)
}

func setView3DCommonHeaders(w http.ResponseWriter) {
	//Why: Sandboxed viewer pages run under an opaque origin ("null"), so viewer/model/asset
	// endpoints must emit ACAO: * without ACAC so credential-free fetches succeed safely.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// View3DHandler serves signed zero-CDN 3D viewer HTML at /preview/view3d/<id>?exp=...&sig=...
// and raw 3D model bytes with Range support at /preview/view3d/<id>/model?exp=...&sig=...
func (s *Service) View3DHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		id, isModel, ok := parseView3DPath(r.URL.Path)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		q := r.URL.Query()
		expRaw := strings.TrimSpace(q.Get("exp"))
		sigRaw := strings.TrimSpace(q.Get("sig"))
		expUnix, err := strconv.ParseInt(expRaw, 10, 64)
		if err != nil || expUnix <= 0 || sigRaw == "" || !s.verifyView3D(id, expUnix, sigRaw) {
			http.Error(w, "forbidden: invalid 3d viewer signature", http.StatusForbidden)
			return
		}
		//Why: Match standard exclusive expiry semantics so links expire at now >= exp.
		if s.nowFn().UTC().Unix() >= expUnix {
			http.Error(w, "preview link expired", http.StatusGone)
			return
		}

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
			slog.Error("failed to fetch 3d preview artifact from store", "id", id, "error", err)
			http.Error(w, "preview storage unavailable", http.StatusBadGateway)
			return
		}
		if !found {
			http.Error(w, "preview artifact not found or expired", http.StatusNotFound)
			return
		}

		safeName := sanitizeFilename(art.Filename)
		//Why: Re-validate self-contained 3D constraints on serve as defense-in-depth in case
		// a non-3D or external-URI artifact was stored before viewer validation.
		if !model3d.IsViewerSupported(safeName) || model3d.ValidateSelfContained(safeName, art.Data) != nil {
			http.Error(w, "unsupported or non-self-contained 3d model", http.StatusUnsupportedMediaType)
			return
		}

		if isModel {
			s.serveView3DModel(w, r, art, safeName)
			return
		}
		s.serveView3DHTML(w, r, art, safeName, expUnix, sigRaw)
	})
}

func parseView3DPath(urlPath string) (id string, isModel bool, ok bool) {
	rest := strings.TrimPrefix(urlPath, View3DPathPrefix)
	if rest == urlPath || rest == "" {
		return "", false, false
	}
	if strings.HasSuffix(rest, "/model") {
		id = strings.TrimSuffix(rest, "/model")
		isModel = true
	} else {
		id = rest
	}
	if !isValidPreviewID(id) {
		return "", false, false
	}
	return id, isModel, true
}

func (s *Service) serveView3DModel(w http.ResponseWriter, r *http.Request, art Artifact, safeName string) {
	// Always derive Content-Type from the validated extension rather than trusting
	// stored metadata so forged or drifted store records cannot alter MIME handling.
	mimeType, ok := model3d.DetectMIME(safeName)
	if !ok || mimeType == "" {
		mimeType = "application/octet-stream"
	}

	setView3DCommonHeaders(w)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", mimeType)
	cd := mime.FormatMediaType("attachment", map[string]string{"filename": safeName})
	if cd == "" {
		cd = `attachment; filename="model.bin"`
	}
	w.Header().Set("Content-Disposition", cd)

	http.ServeContent(w, r, safeName, art.CreatedAt, bytes.NewReader(art.Data))
}

func (s *Service) serveView3DHTML(w http.ResponseWriter, r *http.Request, art Artifact, safeName string, expUnix int64, sig string) {
	modelURL := fmt.Sprintf("%s%s%s/model?exp=%d&sig=%s", s.publicBaseURL, View3DPathPrefix, art.ID, expUnix, sig)
	cssURL := fmt.Sprintf("%s%sviewer3d.css", s.publicBaseURL, AssetsPathPrefix)
	parsersURL := fmt.Sprintf("%s%sviewer3d_parsers.js", s.publicBaseURL, AssetsPathPrefix)
	appURL := fmt.Sprintf("%s%sviewer3d.js", s.publicBaseURL, AssetsPathPrefix)

	mimeType, ok := model3d.DetectMIME(safeName)
	if !ok || mimeType == "" {
		mimeType = "application/octet-stream"
	}

	page := renderView3DHTML(view3DPageData{
		Filename:   safeName,
		MIMEType:   mimeType,
		SizeShort:  formatBytesShort(art.Size),
		ExpiresAt:  art.ExpiresAt.UTC().Format(time.RFC3339),
		ModelURL:   modelURL,
		CSSURL:     cssURL,
		ParsersURL: parsersURL,
		AppURL:     appURL,
	})

	setView3DCommonHeaders(w)
	w.Header().Set("Content-Security-Policy", s.buildView3DCSP())
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(page))
	}
}

type view3DPageData struct {
	Filename   string
	MIMEType   string
	SizeShort  string
	ExpiresAt  string
	ModelURL   string
	CSSURL     string
	ParsersURL string
	AppURL     string
}

func renderView3DHTML(d view3DPageData) string {
	fileEsc := html.EscapeString(d.Filename)
	mimeEsc := html.EscapeString(d.MIMEType)
	sizeEsc := html.EscapeString(d.SizeShort)
	expEsc := html.EscapeString(d.ExpiresAt)
	modelEsc := html.EscapeString(d.ModelURL)

	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
	fmt.Fprintf(&b, "<title>%s - 3D Preview</title>", fileEsc)
	fmt.Fprintf(&b, "<link rel=\"stylesheet\" crossorigin=\"anonymous\" href=\"%s\">", html.EscapeString(d.CSSURL))
	b.WriteString("</head><body>")
	fmt.Fprintf(&b, "<main id=\"viewer-root\" class=\"viewer-shell\" data-model-url=\"%s\" data-filename=\"%s\" data-mime=\"%s\">", modelEsc, fileEsc, mimeEsc)
	b.WriteString("<header class=\"topbar\"><div class=\"title-group\">")
	fmt.Fprintf(&b, "<h1 class=\"title\">%s</h1>", fileEsc)
	fmt.Fprintf(&b, "<div class=\"subtitle\">%s &middot; %s &middot; expires %s</div>", mimeEsc, sizeEsc, expEsc)
	b.WriteString("</div><div class=\"controls\">")
	b.WriteString("<button id=\"btn-reset\" class=\"btn\" type=\"button\">Reset View</button>")
	b.WriteString("<button id=\"btn-wireframe\" class=\"btn\" type=\"button\" aria-pressed=\"false\">Wireframe</button>")
	b.WriteString("<button id=\"btn-autorotate\" class=\"btn\" type=\"button\" aria-pressed=\"false\">Auto-Rotate</button>")
	fmt.Fprintf(&b, "<a class=\"btn\" href=\"%s\" download=\"%s\">Download</a>", modelEsc, fileEsc)
	b.WriteString("</div></header>")
	b.WriteString("<section class=\"stage\"><canvas id=\"gl-canvas\"></canvas>")
	b.WriteString("<div id=\"status-overlay\" class=\"overlay\"><div id=\"status-card\" class=\"status-card\">Initializing viewer...</div></div>")
	b.WriteString("</section>")
	b.WriteString("<footer class=\"statusbar\"><span id=\"mesh-stats\">Preparing geometry...</span>")
	b.WriteString("<span>Left-drag: Orbit &middot; Right/Shift-drag: Pan &middot; Scroll: Zoom</span></footer>")
	b.WriteString("</main>")
	fmt.Fprintf(&b, "<script defer crossorigin=\"anonymous\" src=\"%s\"></script>", html.EscapeString(d.ParsersURL))
	fmt.Fprintf(&b, "<script defer crossorigin=\"anonymous\" src=\"%s\"></script>", html.EscapeString(d.AppURL))
	b.WriteString("</body></html>")
	return b.String()
}

// AssetsHandler serves the embedded zero-CDN 3D viewer static assets at /preview/assets/<file>.
func (s *Service) AssetsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		name := strings.TrimPrefix(r.URL.Path, AssetsPathPrefix)
		mimeType, allowed := viewer3DAssetMIME[name]
		if !allowed {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		data, err := viewer3DAssetsFS.ReadFile("assets/" + name)
		if err != nil {
			http.Error(w, "asset unavailable", http.StatusInternalServerError)
			return
		}

		setView3DCommonHeaders(w)
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Type", mimeType)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	})
}

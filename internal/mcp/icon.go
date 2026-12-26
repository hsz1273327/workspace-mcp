package mcp

import (
	_ "embed"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

const (
	faviconICOPath           = "/favicon.ico"
	iconSVGPath              = "/icon.svg"
	iconPNGPath              = "/icon.png"
	appleTouchIconPath       = "/apple-touch-icon.png"
	iconCacheControl         = "public, max-age=86400"
	svgContentSecurityPolicy = "default-src 'none'; style-src 'none'; script-src 'none'; frame-ancestors 'none'; sandbox"
)

//go:embed assets/icon.svg
var embeddedIconSVG []byte

//go:embed assets/icon.png
var embeddedIconPNG []byte

//go:embed assets/favicon.ico
var embeddedFaviconICO []byte

func resolvePublicBaseURL(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	//Why: Keep path-capable public URLs (oauth.public_url, preview.public_url) ahead of
	// pathless auth.public_origin so reverse-proxy path prefixes are preserved on icon URLs.
	if base := strings.TrimRight(strings.TrimSpace(cfg.Auth.OAuth.PublicURL), "/"); base != "" {
		return base
	}
	if base := strings.TrimRight(strings.TrimSpace(cfg.Preview.PublicURL), "/"); base != "" {
		return base
	}
	return strings.TrimRight(strings.TrimSpace(cfg.Auth.PublicOrigin), "/")
}

func serverIcons(cfg *config.Config) []sdkmcp.Icon {
	if publicBase := resolvePublicBaseURL(cfg); publicBase != "" {
		return []sdkmcp.Icon{
			{
				Source:   publicBase + iconPNGPath,
				MIMEType: "image/png",
				Sizes:    []string{"128x128"},
			},
			{
				Source:   publicBase + iconSVGPath,
				MIMEType: "image/svg+xml",
				Sizes:    []string{"any"},
			},
		}
	}

	return []sdkmcp.Icon{
		{
			Source:   "data:image/png;base64," + base64.StdEncoding.EncodeToString(embeddedIconPNG),
			MIMEType: "image/png",
			Sizes:    []string{"128x128"},
		},
		{
			Source:   "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(embeddedIconSVG),
			MIMEType: "image/svg+xml",
			Sizes:    []string{"any"},
		},
	}
}

func registerIconRoutes(mux *http.ServeMux) {
	mux.Handle(faviconICOPath, staticIconHandler("image/x-icon", embeddedFaviconICO, ""))
	mux.Handle(iconSVGPath, staticIconHandler("image/svg+xml; charset=utf-8", embeddedIconSVG, svgContentSecurityPolicy))
	mux.Handle(iconPNGPath, staticIconHandler("image/png", embeddedIconPNG, ""))
	mux.Handle(appleTouchIconPath, staticIconHandler("image/png", embeddedIconPNG, ""))
}

func staticIconHandler(contentType string, data []byte, csp string) http.Handler {
	contentLength := strconv.Itoa(len(data))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", iconCacheControl)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		w.Header().Set("Content-Length", contentLength)
		if csp != "" {
			w.Header().Set("Content-Security-Policy", csp)
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}

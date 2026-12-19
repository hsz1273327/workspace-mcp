package preview

import (
	"strings"
	"testing"
)

func TestRenderGalleryHTML_PreservesBasePathPrefix(t *testing.T) {
	m := galleryManifest{
		Title:     "Compare",
		ExpiresAt: "2026-12-17T12:00:00Z",
		Items: []GalleryItemResult{
			{
				Label:       "A",
				Filename:    "a.png",
				MIMEType:    "image/png",
				Kind:        "image",
				Size:        123,
				URL:         "https://example.com/mcp/preview/item1?sig=abc",
				DownloadURL: "https://example.com/mcp/preview/item1?sig=abc&download=1",
			},
		},
	}
	out := renderGalleryHTML(m, "https://example.com/mcp")
	if !strings.Contains(out, `src="/mcp/preview/item1?sig=abc"`) {
		t.Fatalf("expected gallery HTML to preserve /mcp base path prefix, got: %s", out)
	}
	if !strings.Contains(out, `href="/mcp/preview/item1?sig=abc&amp;download=1"`) {
		t.Fatalf("expected gallery download link to preserve /mcp base path prefix, got: %s", out)
	}
}

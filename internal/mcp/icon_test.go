package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestIconRoutesUnauthenticatedAndHeaders(t *testing.T) {
	deps := newTestDeps(t, false)
	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	cases := []struct {
		path        string
		contentType string
		wantBody    []byte
		wantCSP     bool
	}{
		{
			path:        faviconICOPath,
			contentType: "image/x-icon",
			wantBody:    embeddedFaviconICO,
			wantCSP:     false,
		},
		{
			path:        iconSVGPath,
			contentType: "image/svg+xml; charset=utf-8",
			wantBody:    embeddedIconSVG,
			wantCSP:     true,
		},
		{
			path:        iconPNGPath,
			contentType: "image/png",
			wantBody:    embeddedIconPNG,
			wantCSP:     false,
		},
		{
			path:        appleTouchIconPath,
			contentType: "image/png",
			wantBody:    embeddedIconPNG,
			wantCSP:     false,
		},
	}

	for _, tc := range cases {
		t.Run("GET "+tc.path, func(t *testing.T) {
			resp, err := ts.Client().Get(ts.URL + tc.path)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.path, err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read body %s: %v", tc.path, err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 for %s, got %d", tc.path, resp.StatusCode)
			}
			if got := resp.Header.Get("Content-Type"); got != tc.contentType {
				t.Fatalf("Content-Type for %s = %q, want %q", tc.path, got, tc.contentType)
			}
			if got := resp.Header.Get("Cache-Control"); got != iconCacheControl {
				t.Fatalf("Cache-Control for %s = %q, want %q", tc.path, got, iconCacheControl)
			}
			if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options for %s = %q, want nosniff", tc.path, got)
			}
			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
				t.Fatalf("Access-Control-Allow-Origin for %s = %q, want *", tc.path, got)
			}
			if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "cross-origin" {
				t.Fatalf("Cross-Origin-Resource-Policy for %s = %q, want cross-origin", tc.path, got)
			}
			gotCSP := resp.Header.Get("Content-Security-Policy")
			if tc.wantCSP {
				if !strings.Contains(gotCSP, "default-src 'none'") || !strings.Contains(gotCSP, "frame-ancestors 'none'") || !strings.Contains(gotCSP, "sandbox") {
					t.Fatalf("unexpected SVG CSP for %s: %q", tc.path, gotCSP)
				}
			} else if gotCSP != "" {
				t.Fatalf("unexpected CSP header for %s: %q", tc.path, gotCSP)
			}
			if !bytes.Equal(body, tc.wantBody) {
				t.Fatalf("body mismatch for %s (got %d bytes, want %d bytes)", tc.path, len(body), len(tc.wantBody))
			}
		})

		t.Run("HEAD "+tc.path, func(t *testing.T) {
			resp, err := ts.Client().Head(ts.URL + tc.path)
			if err != nil {
				t.Fatalf("HEAD %s: %v", tc.path, err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read HEAD body %s: %v", tc.path, err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 for HEAD %s, got %d", tc.path, resp.StatusCode)
			}
			if len(body) != 0 {
				t.Fatalf("expected empty body for HEAD %s, got %d bytes", tc.path, len(body))
			}
			if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(tc.wantBody)) {
				t.Fatalf("Content-Length for HEAD %s = %q, want %d", tc.path, got, len(tc.wantBody))
			}
		})

		t.Run("POST "+tc.path+" method not allowed", func(t *testing.T) {
			resp, err := ts.Client().Post(ts.URL+tc.path, "application/octet-stream", strings.NewReader("x"))
			if err != nil {
				t.Fatalf("POST %s: %v", tc.path, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("expected 405 for POST %s, got %d", tc.path, resp.StatusCode)
			}
			if allow := resp.Header.Get("Allow"); allow != "GET, HEAD" {
				t.Fatalf("Allow header for POST %s = %q, want %q", tc.path, allow, "GET, HEAD")
			}
		})
	}

	// Existing auth enforcement on /mcp remains intact.
	mcpResp, err := ts.Client().Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /mcp, got %d", mcpResp.StatusCode)
	}
}

func TestIconRoutesHostAllowlistEnforcement(t *testing.T) {
	deps := newTestDeps(t, false)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	for _, p := range []string{faviconICOPath, iconSVGPath, iconPNGPath, appleTouchIconPath} {
		evilReq := httptest.NewRequest(http.MethodGet, p, nil)
		evilReq.Host = "evil.example.net"
		evilRec := httptest.NewRecorder()
		handler.ServeHTTP(evilRec, evilReq)
		if evilRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for evil Host on %s, got %d", p, evilRec.Code)
		}

		okReq := httptest.NewRequest(http.MethodGet, p, nil)
		okReq.Host = "mcp.example.com"
		okRec := httptest.NewRecorder()
		handler.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK {
			t.Fatalf("expected 200 for allowed Host on %s, got %d", p, okRec.Code)
		}
	}
}

func TestServerInfoIcons(t *testing.T) {
	connectAndReadServerInfo := func(t *testing.T, deps Dependencies) *sdkmcp.Implementation {
		t.Helper()
		handler, err := mustNewTestHTTPHandler(t, deps)
		if err != nil {
			t.Fatalf("NewHTTPHandler: %v", err)
		}
		ts := httptest.NewServer(handler)
		defer ts.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "0.1.0"}, nil)
		session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
			Endpoint:             ts.URL + "/mcp",
			HTTPClient:           ts.Client(),
			DisableStandaloneSSE: true,
		}, nil)
		if err != nil {
			t.Fatalf("client.Connect: %v", err)
		}
		defer func() { _ = session.Close() }()

		initRes := session.InitializeResult()
		if initRes == nil || initRes.ServerInfo == nil {
			t.Fatalf("expected non-nil InitializeResult.ServerInfo, got %#v", initRes)
		}
		return initRes.ServerInfo
	}

	t.Run("uses auth.oauth.public_url when configured", func(t *testing.T) {
		deps := newTestDeps(t, true)
		deps.Config.Auth.OAuth.PublicURL = "https://mcp.example.com/"
		deps.Config.Preview.PublicURL = "https://mcp.example.com/preview"

		info := connectAndReadServerInfo(t, deps)
		if info.Name != "workspace-mcp" || info.Title != "Workspace MCP" {
			t.Fatalf("unexpected serverInfo identity: name=%q title=%q", info.Name, info.Title)
		}
		if len(info.Icons) != 2 {
			t.Fatalf("expected 2 server icons, got %d: %#v", len(info.Icons), info.Icons)
		}
		if info.Icons[0].Source != "https://mcp.example.com/icon.png" || info.Icons[0].MIMEType != "image/png" || len(info.Icons[0].Sizes) != 1 || info.Icons[0].Sizes[0] != "128x128" {
			t.Fatalf("unexpected primary icon: %#v", info.Icons[0])
		}
		if info.Icons[1].Source != "https://mcp.example.com/icon.svg" || info.Icons[1].MIMEType != "image/svg+xml" || len(info.Icons[1].Sizes) != 1 || info.Icons[1].Sizes[0] != "any" {
			t.Fatalf("unexpected fallback svg icon: %#v", info.Icons[1])
		}
	})

	t.Run("falls back to preview.public_url when oauth public_url is empty", func(t *testing.T) {
		deps := newTestDeps(t, true)
		deps.Config.Auth.OAuth.PublicURL = ""
		deps.Config.Preview.PublicURL = "https://preview.example.com/"

		info := connectAndReadServerInfo(t, deps)
		if len(info.Icons) != 2 {
			t.Fatalf("expected 2 server icons, got %d", len(info.Icons))
		}
		if info.Icons[0].Source != "https://preview.example.com/icon.png" {
			t.Fatalf("unexpected primary icon source: %q", info.Icons[0].Source)
		}
		if info.Icons[1].Source != "https://preview.example.com/icon.svg" {
			t.Fatalf("unexpected svg icon source: %q", info.Icons[1].Source)
		}
	})

	t.Run("falls back to data URIs when public_url is unset", func(t *testing.T) {
		deps := newTestDeps(t, true)
		deps.Config.Auth.OAuth.PublicURL = ""
		deps.Config.Preview.PublicURL = ""

		info := connectAndReadServerInfo(t, deps)
		if len(info.Icons) != 2 {
			t.Fatalf("expected 2 server icons, got %d", len(info.Icons))
		}

		const pngPrefix = "data:image/png;base64,"
		if !strings.HasPrefix(info.Icons[0].Source, pngPrefix) {
			t.Fatalf("expected PNG data URI, got %q", info.Icons[0].Source)
		}
		decodedPNG, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(info.Icons[0].Source, pngPrefix))
		if err != nil || !bytes.Equal(decodedPNG, embeddedIconPNG) {
			t.Fatalf("decoded PNG data URI mismatch (err=%v)", err)
		}

		const svgPrefix = "data:image/svg+xml;base64,"
		if !strings.HasPrefix(info.Icons[1].Source, svgPrefix) {
			t.Fatalf("expected SVG data URI, got %q", info.Icons[1].Source)
		}
		decodedSVG, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(info.Icons[1].Source, svgPrefix))
		if err != nil || !bytes.Equal(decodedSVG, embeddedIconSVG) {
			t.Fatalf("decoded SVG data URI mismatch (err=%v)", err)
		}
	})
}

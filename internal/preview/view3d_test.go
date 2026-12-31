package preview

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/model3d"
)

func makeValidASCIISTL() []byte {
	return []byte("solid tri\nfacet normal 0 0 1\nouter loop\nvertex 0 0 0\nvertex 1 0 0\nvertex 0 1 0\nendloop\nendfacet\nendsolid tri\n")
}

func makeValidGLB() []byte {
	jsonChunk := []byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3"}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`)
	for len(jsonChunk)%4 != 0 {
		jsonChunk = append(jsonChunk, ' ')
	}
	binChunk := make([]byte, 36)
	total := 12 + 8 + len(jsonChunk) + 8 + len(binChunk)
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], 0x46546C67)
	binary.LittleEndian.PutUint32(buf[4:8], 2)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(total))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(jsonChunk)))
	binary.LittleEndian.PutUint32(buf[16:20], 0x4E4F534A)
	copy(buf[20:], jsonChunk)
	binOff := 20 + len(jsonChunk)
	binary.LittleEndian.PutUint32(buf[binOff:binOff+4], uint32(len(binChunk)))
	binary.LittleEndian.PutUint32(buf[binOff+4:binOff+8], 0x004E4942)
	copy(buf[binOff+8:], binChunk)
	return buf
}

func newView3DTestService(t *testing.T, baseURL string, nowFn func() time.Time) *Service {
	t.Helper()
	svc, err := NewService(Options{
		Store:         &memGalleryStore{items: make(map[string]Artifact)},
		PublicBaseURL: baseURL,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    10 * time.Minute,
		MaxTTL:        time.Hour,
		MaxFileBytes:  1024 * 1024,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewService(%q): %v", baseURL, err)
	}
	return svc
}

func TestView3DMIMEDetectionAndViewerURLGating(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newView3DTestService(t, "https://mcp.example.com", func() time.Time { return now })

	cases := []struct {
		name          string
		filename      string
		data          []byte
		wantMIME      string
		wantViewerURL bool
	}{
		{"glb", "mesh.glb", makeValidGLB(), model3d.MIMEGLB, true},
		{"gltf_embedded", "mesh.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"count":3,"type":"VEC3"}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`), model3d.MIMEGLTF, true},
		{"gltf_zero_tri", "empty.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AAAA","byteLength":3}]}`), model3d.MIMEGLTF, false},
		{"stl_ascii", "part.stl", makeValidASCIISTL(), model3d.MIMESTL, true},
		{"obj_clean", "cube.obj", []byte("v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n"), model3d.MIMEOBJ, true},
		{"blend_download_only", "scene.blend", []byte("BLENDER-v305"), model3d.MIMEBlend, false},
		{"gltf_external_uri", "ext.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"https://cdn.example.com/a.bin"}]}`), model3d.MIMEGLTF, false},
		{"gltf_draco_wasm", "draco.gltf", []byte(`{"asset":{"version":"2.0"},"extensionsRequired":["KHR_draco_mesh_compression"]}`), model3d.MIMEGLTF, false},
		{"gltf_missing_buf_uri", "nobuf.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`), model3d.MIMEGLTF, false},
		{"stl_zero_tri", "empty.stl", make([]byte, 84), model3d.MIMESTL, false},
		{"obj_mtllib", "mat.obj", []byte("mtllib mat.mtl\nv 0 0 0\n"), model3d.MIMEOBJ, false},
		{"obj_unicode_mtllib", "mat_nb.obj", []byte("\u00a0mtllib evil.mtl\nv 0 0 0\n"), model3d.MIMEOBJ, false},
		{"png_non_3d", "img.png", []byte("\x89PNG\r\n\x1a\nxxxx"), "image/png", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := svc.Create(context.Background(), tc.filename, tc.data, 5*time.Minute, "c1", "test")
			if err != nil {
				t.Fatalf("Create(%s): %v", tc.filename, err)
			}
			if res.MIMEType != tc.wantMIME {
				t.Fatalf("MIME = %q, want %q", res.MIMEType, tc.wantMIME)
			}
			if tc.wantViewerURL {
				if !strings.HasPrefix(res.ViewerURL, "https://mcp.example.com/preview/view3d/"+res.ID+"?exp=") {
					t.Fatalf("unexpected ViewerURL = %q", res.ViewerURL)
				}
			} else if res.ViewerURL != "" {
				t.Fatalf("expected empty ViewerURL for %s, got %q", tc.filename, res.ViewerURL)
			}
		})
	}
}

func TestView3DSignedRoutesCSPCORSAndRange(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	bases := []string{
		"https://mcp.example.com",
		"https://proxy.example.com/mcp-prefix",
	}

	for _, base := range bases {
		t.Run(base, func(t *testing.T) {
			curNow := now
			svc := newView3DTestService(t, base, func() time.Time { return curNow })
			stlBytes := makeValidASCIISTL()
			res, err := svc.Create(context.Background(), "bracket.stl", stlBytes, 5*time.Minute, "c1", "test")
			if err != nil {
				t.Fatalf("Create: %v", err)
			}

			mux := http.NewServeMux()
			if err := svc.RegisterRoutes(func(spec RouteSpec) error {
				mux.Handle(spec.Pattern, spec.Handler)
				return nil
			}); err != nil {
				t.Fatalf("RegisterRoutes: %v", err)
			}

			vu, err := url.Parse(res.ViewerURL)
			if err != nil {
				t.Fatalf("parse ViewerURL: %v", err)
			}
			// Strip optional reverse-proxy prefix to simulate upstream path reaching Go mux.
			baseParsed, _ := url.Parse(base)
			viewerReqPath := strings.TrimPrefix(vu.Path, strings.TrimRight(baseParsed.Path, "/")) + "?" + vu.RawQuery

			// 1. Viewer HTML route: 200, exact sandbox CSP, ACAO: *, no ACAC, zero inline script/style.
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, viewerReqPath, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("viewer HTML status = %d, body = %s", rec.Code, rec.Body.String())
			}
			wantCSP := "sandbox allow-scripts allow-downloads; default-src 'none'; script-src " + base + "/preview/assets/; style-src " + base + "/preview/assets/; connect-src " + base + "/preview/view3d/; img-src data: blob: " + base + "/preview/assets/; object-src 'none'; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
			if gotCSP := rec.Header().Get("Content-Security-Policy"); gotCSP != wantCSP {
				t.Fatalf("CSP mismatch:\ngot:  %s\nwant: %s", gotCSP, wantCSP)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
				t.Fatalf("viewer HTML ACAO = %q, want *", got)
			}
			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
				t.Fatalf("viewer HTML must not set ACAC, got %q", got)
			}
			body := rec.Body.String()
			if strings.Contains(body, "<style>") || strings.Contains(body, "<script>") {
				t.Fatalf("viewer HTML must not contain inline <style> or <script>")
			}
			if !strings.Contains(body, base+"/preview/assets/viewer3d.js") || !strings.Contains(body, base+"/preview/view3d/"+res.ID+"/model?") {
				t.Fatalf("viewer HTML missing expected base-scoped asset/model URLs")
			}

			// 2. Model route with Range support (206 Partial Content), ACAO: *, no ACAC.
			modelReqPath := View3DPathPrefix + res.ID + "/model?" + vu.RawQuery
			mReq := httptest.NewRequest(http.MethodGet, modelReqPath, nil)
			mReq.Header.Set("Range", "bytes=0-9")
			mRec := httptest.NewRecorder()
			mux.ServeHTTP(mRec, mReq)
			if mRec.Code != http.StatusPartialContent {
				t.Fatalf("model Range status = %d, want 206", mRec.Code)
			}
			if mRec.Body.String() != string(stlBytes[:10]) {
				t.Fatalf("model Range body = %q, want %q", mRec.Body.String(), string(stlBytes[:10]))
			}
			if mRec.Header().Get("Access-Control-Allow-Origin") != "*" || mRec.Header().Get("Access-Control-Allow-Credentials") != "" {
				t.Fatalf("unexpected model CORS headers: ACAO=%q ACAC=%q", mRec.Header().Get("Access-Control-Allow-Origin"), mRec.Header().Get("Access-Control-Allow-Credentials"))
			}

			// 3. Raw /preview/<id> route MUST NOT emit ACAO and MUST reject view3d signature (domain separation).
			pu, _ := url.Parse(res.URL)
			rawReqPath := strings.TrimPrefix(pu.Path, strings.TrimRight(baseParsed.Path, "/")) + "?" + pu.RawQuery
			rawRec := httptest.NewRecorder()
			mux.ServeHTTP(rawRec, httptest.NewRequest(http.MethodGet, rawReqPath, nil))
			if rawRec.Code != http.StatusOK {
				t.Fatalf("raw preview status = %d, want 200", rawRec.Code)
			}
			if rawRec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("raw /preview/<id> must NOT set ACAO, got %q", rawRec.Header().Get("Access-Control-Allow-Origin"))
			}
			// Cross-domain signature replay must fail with 403 in both directions.
			replayToView3D := httptest.NewRecorder()
			mux.ServeHTTP(replayToView3D, httptest.NewRequest(http.MethodGet, View3DPathPrefix+res.ID+"?"+pu.RawQuery, nil))
			if replayToView3D.Code != http.StatusForbidden {
				t.Fatalf("raw sig on view3d status = %d, want 403", replayToView3D.Code)
			}
			replayToRaw := httptest.NewRecorder()
			mux.ServeHTTP(replayToRaw, httptest.NewRequest(http.MethodGet, URLPathPrefix+res.ID+"?"+vu.RawQuery, nil))
			if replayToRaw.Code != http.StatusForbidden {
				t.Fatalf("view3d sig on raw preview status = %d, want 403", replayToRaw.Code)
			}

			// 4. Expiration returns 410 Gone on viewer and model routes.
			curNow = now.Add(6 * time.Minute)
			expRec := httptest.NewRecorder()
			mux.ServeHTTP(expRec, httptest.NewRequest(http.MethodGet, viewerReqPath, nil))
			if expRec.Code != http.StatusGone {
				t.Fatalf("expired viewer status = %d, want 410", expRec.Code)
			}
			expModelRec := httptest.NewRecorder()
			mux.ServeHTTP(expModelRec, httptest.NewRequest(http.MethodGet, modelReqPath, nil))
			if expModelRec.Code != http.StatusGone {
				t.Fatalf("expired model status = %d, want 410", expModelRec.Code)
			}
		})
	}
}

func TestView3DAssetsHandlerAndDefenseInDepth(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newView3DTestService(t, "https://mcp.example.com", func() time.Time { return now })

	// Assets allowlist and traversal rejection.
	for _, asset := range []string{"viewer3d.css", "viewer3d_parsers.js", "viewer3d.js"} {
		rec := httptest.NewRecorder()
		svc.AssetsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, AssetsPathPrefix+asset, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("asset %s: status=%d len=%d", asset, rec.Code, rec.Body.Len())
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("asset %s CORS mismatch", asset)
		}
	}
	for _, bad := range []string{"../service.go", "unknown.js", ""} {
		rec := httptest.NewRecorder()
		svc.AssetsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, AssetsPathPrefix+bad, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("bad asset %q status = %d, want 404", bad, rec.Code)
		}
	}
	postRec := httptest.NewRecorder()
	svc.AssetsHandler().ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, AssetsPathPrefix+"viewer3d.js", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST asset status = %d, want 405", postRec.Code)
	}

	// Defense-in-depth: valid view3d sig for an external-URI OBJ artifact is rejected with 415.
	badObj, err := svc.Create(context.Background(), "bad.obj", []byte("mtllib evil.mtl\nv 0 0 0\n"), 5*time.Minute, "c1", "test")
	if err != nil {
		t.Fatalf("Create bad.obj: %v", err)
	}
	expUnix := now.Add(5 * time.Minute).Unix()
	forcedURL := svc.buildView3DURL(badObj.ID, expUnix)
	fu, _ := url.Parse(forcedURL)
	rec := httptest.NewRecorder()
	svc.View3DHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fu.Path+"?"+fu.RawQuery, nil))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-self-contained 3D serve status = %d, want 415", rec.Code)
	}
}

func TestView3DGalleryIntegrationPreservesZeroScriptCSP(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := newView3DTestService(t, "https://mcp.example.com", func() time.Time { return now })

	gal, err := svc.CreateGallery(context.Background(), "3D Review", []GalleryItemInput{
		{Filename: "part.stl", Label: "Bracket STL", Data: makeValidASCIISTL(), Source: "test"},
		{Filename: "shot.png", Label: "Render PNG", Data: []byte("\x89PNG\r\n\x1a\n12345"), Source: "test"},
	}, 5*time.Minute, "c1")
	if err != nil {
		t.Fatalf("CreateGallery: %v", err)
	}
	if len(gal.Items) != 2 {
		t.Fatalf("expected 2 gallery items, got %d", len(gal.Items))
	}
	if gal.Items[0].Kind != "model3d" || gal.Items[0].ViewerURL == "" {
		t.Fatalf("expected model3d item with ViewerURL, got %+v", gal.Items[0])
	}
	if gal.Items[1].Kind != "image" || gal.Items[1].ViewerURL != "" {
		t.Fatalf("expected image item without ViewerURL, got %+v", gal.Items[1])
	}

	gu, _ := url.Parse(gal.URL)
	rec := httptest.NewRecorder()
	svc.HTTPHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, gu.Path+"?"+gu.RawQuery, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("gallery HTML status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != GalleryCSP {
		t.Fatalf("GalleryCSP changed: got %q, want %q", got, GalleryCSP)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("gallery HTML must NOT emit ACAO, got %q", got)
	}
	if !strings.Contains(rec.Body.String(), "Open 3D Viewer") {
		t.Fatalf("expected Open 3D Viewer link in gallery HTML")
	}
}

func TestNewServiceRejectsCSPUnsafePublicBaseURL(t *testing.T) {
	for _, bad := range []string{
		"https://mcp.example.com; script-src *",
		"http://public.example.com",
		"https://mcp.example.com?foo=bar",
	} {
		if _, err := NewService(Options{
			Store:         &memGalleryStore{items: make(map[string]Artifact)},
			PublicBaseURL: bad,
			SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		}); err == nil {
			t.Fatalf("expected NewService to reject %q", bad)
		}
	}
}

func TestView3DReadSlotSaturationReturns503(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc, err := NewService(Options{
		Store:              &memGalleryStore{items: make(map[string]Artifact)},
		PublicBaseURL:      "https://mcp.example.com",
		SigningSecret:      []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:         10 * time.Minute,
		MaxTTL:             time.Hour,
		MaxFileBytes:       1024 * 1024,
		MaxConcurrentReads: 1,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	res, err := svc.Create(context.Background(), "part.stl", makeValidASCIISTL(), 5*time.Minute, "c1", "test")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Hold the single read slot to simulate saturation.
	svc.readSlots <- struct{}{}
	defer func() { <-svc.readSlots }()

	vu, _ := url.Parse(res.ViewerURL)
	rec := httptest.NewRecorder()
	svc.View3DHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, vu.Path+"?"+vu.RawQuery, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated View3DHandler status = %d, want 503", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", rec.Header().Get("Retry-After"))
	}
}

func TestView3DOverCapBinarySTLOmitsViewerURL(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc, err := NewService(Options{
		Store:         &memGalleryStore{items: make(map[string]Artifact)},
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		DefaultTTL:    10 * time.Minute,
		MaxTTL:        time.Hour,
		MaxFileBytes:  30 * 1024 * 1024,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	overCap := make([]byte, 84+(model3d.MaxViewerTriangles+1)*50)
	binary.LittleEndian.PutUint32(overCap[80:84], model3d.MaxViewerTriangles+1)
	res, err := svc.Create(context.Background(), "huge.stl", overCap, 5*time.Minute, "c1", "test")
	if err != nil {
		t.Fatalf("Create over-cap STL: %v", err)
	}
	if res.ViewerURL != "" {
		t.Fatalf("expected empty ViewerURL for %d-triangle STL, got %q", model3d.MaxViewerTriangles+1, res.ViewerURL)
	}
}

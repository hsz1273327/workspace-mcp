package workspace

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func makeTinyPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 255, G: 0, B: 0, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestReadImageValidationAndAlias(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "game")
	if err := os.MkdirAll(filepath.Join(repo, "shots"), 0o755); err != nil {
		t.Fatal(err)
	}

	pngBytes := makeTinyPNG(t)
	if err := os.WriteFile(filepath.Join(repo, "shots", "frame.png"), pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "shots", "icon.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "shots", "empty.png"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	oversized := filepath.Join(repo, "shots", "huge.png")
	if err := os.WriteFile(oversized, pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(oversized, maxReadImageBytes+1); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, []string{"github.com/org/game"})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	alias := security.WorkspaceAlias("github.com/org/game")

	res, err := svc.ReadImage(alias + "/shots/frame.png")
	if err != nil {
		t.Fatalf("ReadImage via alias failed: %v", err)
	}
	if res.MIMEType != "image/png" || res.Project != "github.com/org/game" || res.Alias != alias || !bytes.Equal(res.Data, pngBytes) {
		t.Fatalf("unexpected ReadImage result: %+v", res)
	}

	for _, bad := range []string{
		alias + "/shots/icon.svg",
		alias + "/shots/empty.png",
		alias + "/shots/huge.png",
		alias + "/shots",
		alias + "/../../etc/passwd",
	} {
		if _, err := svc.ReadImage(bad); err == nil {
			t.Errorf("expected ReadImage(%q) to fail", bad)
		}
	}
}

func TestListInboxAndImportAsset(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "game")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	inbox := t.TempDir()
	if err := os.MkdirAll(filepath.Join(inbox, "card-game"), 0o755); err != nil {
		t.Fatal(err)
	}
	pngBytes := makeTinyPNG(t)
	if err := os.WriteFile(filepath.Join(inbox, "card-game", "bg.png"), pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inbox, "card-game", "uploading.png.partial"), []byte("half"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inbox, ".hidden.png"), pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, []string{"github.com/org/game"})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	alias := security.WorkspaceAlias("github.com/org/game")

	listed, err := svc.ListInbox(inbox, "", 3, 50)
	if err != nil {
		t.Fatalf("ListInbox failed: %v", err)
	}
	foundBG := false
	for _, e := range listed.Entries {
		if strings.HasPrefix(e.Name, ".") || strings.HasSuffix(e.Name, ".partial") {
			t.Fatalf("ListInbox should skip hidden and .partial entries, got %+v", e)
		}
		if e.Path == "card-game/bg.png" {
			foundBG = true
		}
	}
	if !foundBG {
		t.Fatalf("expected card-game/bg.png in inbox listing, got %+v", listed.Entries)
	}

	// Reject importing .partial or escaping inbox
	if _, err := svc.ImportAsset(inbox, "card-game/uploading.png.partial", alias+"/assets/bg.png", 1024*1024, false); err == nil {
		t.Fatal("expected .partial import to fail")
	}
	if _, err := svc.ImportAsset(inbox, "../outside.png", alias+"/assets/bg.png", 1024*1024, false); err == nil {
		t.Fatal("expected inbox traversal to fail")
	}

	// Import into new nested path via dot-free workspace alias
	imp, err := svc.ImportAsset(inbox, "card-game/bg.png", alias+"/assets/bg/mars.png", 1024*1024, false)
	if err != nil {
		t.Fatalf("ImportAsset failed: %v", err)
	}
	if imp.BytesCopied != int64(len(pngBytes)) || imp.Overwritten || imp.Project != "github.com/org/game" || imp.Alias != alias {
		t.Fatalf("unexpected ImportAsset result: %+v", imp)
	}

	// Overwrite=false must reject existing target; Overwrite=true must succeed
	if _, err := svc.ImportAsset(inbox, "card-game/bg.png", alias+"/assets/bg/mars.png", 1024*1024, false); err == nil {
		t.Fatal("expected duplicate import without overwrite=true to fail")
	}
	imp2, err := svc.ImportAsset(inbox, "card-game/bg.png", alias+"/assets/bg/mars.png", 1024*1024, true)
	if err != nil || !imp2.Overwritten {
		t.Fatalf("expected overwrite=true import to succeed, got res=%+v err=%v", imp2, err)
	}

	// Reject symlink destination even when overwrite=true, and reject symlinked parent escaping workspace
	outsideDir := t.TempDir()
	escapeLink := filepath.Join(repo, "escape_dir")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportAsset(inbox, "card-game/bg.png", alias+"/escape_dir/evil.png", 1024*1024, true); err == nil {
		t.Fatal("expected symlinked directory escape to be rejected")
	}
	fileLink := filepath.Join(repo, "assets", "bg", "link.png")
	if err := os.Symlink(filepath.Join(repo, "assets", "bg", "mars.png"), fileLink); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportAsset(inbox, "card-game/bg.png", alias+"/assets/bg/link.png", 1024*1024, true); err == nil {
		t.Fatal("expected symlink destination overwrite to be rejected")
	}

	// Exceeding maxBytes must fail
	if _, err := svc.ImportAsset(inbox, "card-game/bg.png", alias+"/assets/bg/smallcap.png", 4, true); err == nil {
		t.Fatal("expected oversized asset import to fail")
	}
}

func TestSyncInboxHTTPTrigger(t *testing.T) {
	t.Setenv("TEST_SYNC_PASS", "s3cr3t")
	var gotUser, gotPass, gotBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gotUser, gotPass, _ = r.BasicAuth()
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		gotBody = buf.String()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	res, err := SyncInbox(context.Background(), SyncInboxOptions{
		URL:              srv.URL + "/sync/copy",
		Payload:          `{"srcFs":"gdrive:inbox","dstFs":"/assets-inbox"}`,
		BasicAuthUser:    "syncbot",
		BasicAuthPassEnv: "TEST_SYNC_PASS",
		Timeout:          5 * time.Second,
		HTTPClient:       srv.Client(),
	})
	if err != nil {
		t.Fatalf("SyncInbox failed: %v", err)
	}
	if res.StatusCode != http.StatusOK || gotUser != "syncbot" || gotPass != "s3cr3t" || !strings.Contains(gotBody, "gdrive:inbox") {
		t.Fatalf("unexpected SyncInbox outcome: res=%+v user=%q body=%q", res, gotUser, gotBody)
	}

	// Reject URLs containing embedded userinfo credentials (including non-http(s) and malformed URLs)
	// without echoing secrets in error strings.
	for _, badURL := range []string{
		"http://user:s3cr3t@127.0.0.1:5572/sync/copy",
		"https://user@127.0.0.1:5572/sync/copy",
		"ftp://user:s3cr3t@127.0.0.1:5572/sync/copy",
		"://user:s3cr3t@bad",
	} {
		_, err := SyncInbox(context.Background(), SyncInboxOptions{URL: badURL})
		if err == nil {
			t.Fatalf("expected SyncInbox to reject invalid/credentialed URL %q", badURL)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("error message leaked embedded credential: %v", err)
		}
	}
}

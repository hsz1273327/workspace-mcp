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

	"github.com/hsz1273327/workspace-mcp/internal/config"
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

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/game"}))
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

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/game"}))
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

	// Writing into .git metadata paths must be rejected even with overwrite=true
	for _, gitDest := range []string{
		alias + "/.git/config",
		alias + "/.git/HEAD",
		alias + "/.GIT/config",
		alias + "/sub/.git/config",
	} {
		if _, err := svc.ImportAsset(inbox, "card-game/bg.png", gitDest, 1024, true); err == nil {
			t.Fatalf("expected ImportAsset to reject .git metadata destination %q", gitDest)
		}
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

func TestSyncInboxAsyncTriggerAndJobStatusPolling(t *testing.T) {
	t.Setenv("TEST_ASYNC_PASS", "polly-pass")

	var (
		lastPath string
		lastUser string
		lastPass string
		lastBody string
	)
	jobFinished := false
	jobSuccess := false
	jobError := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.Path
		lastUser, lastPass, _ = r.BasicAuth()
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		lastBody = buf.String()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/copy":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jobid":42}`))
		case "/job/status":
			if strings.Contains(lastBody, `"jobid":999`) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"job not found"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			if !jobFinished {
				_, _ = w.Write([]byte(`{"finished":false,"success":false,"error":"","duration":3.5}`))
				return
			}
			if jobError != "" {
				_, _ = w.Write([]byte(`{"finished":true,"success":false,"error":"` + jobError + `","duration":8.2}`))
				return
			}
			_, _ = w.Write([]byte(`{"finished":true,"success":true,"error":"","duration":12.4}`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	baseOpts := SyncInboxOptions{
		URL:              srv.URL + "/sync/copy",
		Payload:          `{"srcFs":"gdrive:share","dstFs":"/assets-inbox","_async":true}`,
		BasicAuthUser:    "syncbot",
		BasicAuthPassEnv: "TEST_ASYNC_PASS",
		Timeout:          5 * time.Second,
		HTTPClient:       srv.Client(),
	}

	// 1. Trigger async sync -> returns async=true and job_id=42
	trig, err := SyncInbox(context.Background(), baseOpts)
	if err != nil {
		t.Fatalf("async SyncInbox trigger failed: %v", err)
	}
	if !trig.Async || lastPath != "/sync/copy" || lastUser != "syncbot" || lastPass != "polly-pass" {
		t.Fatalf("unexpected async trigger result: %+v (path=%s user=%s)", trig, lastPath, lastUser)
	}
	jobIDNum, ok := trig.JobID.(int64)
	if !ok || jobIDNum != 42 {
		t.Fatalf("expected job_id=42 (int64), got %#v (%T)", trig.JobID, trig.JobID)
	}

	// 2. Poll running job via derived /job/status
	pollOpts := baseOpts
	pollOpts.JobID = trig.JobID
	st1, err := SyncInbox(context.Background(), pollOpts)
	if err != nil {
		t.Fatalf("poll running job failed: %v", err)
	}
	if lastPath != "/job/status" || !strings.Contains(lastBody, `"jobid":42`) {
		t.Fatalf("unexpected status request: path=%s body=%s", lastPath, lastBody)
	}
	if st1.Finished == nil || *st1.Finished || st1.Success == nil || *st1.Success || st1.DurationSec == nil || *st1.DurationSec != 3.5 {
		t.Fatalf("unexpected running job status: %+v", st1)
	}

	// 3. Poll completed success job
	jobFinished = true
	jobSuccess = true
	st2, err := SyncInbox(context.Background(), pollOpts)
	if err != nil {
		t.Fatalf("poll completed job failed: %v", err)
	}
	if st2.Finished == nil || !*st2.Finished || st2.Success == nil || !*st2.Success || st2.Error != "" {
		t.Fatalf("unexpected completed job status: %+v", st2)
	}
	_ = jobSuccess

	// 4. Poll failed job with non-empty error
	jobError = "oauth token expired"
	st3, err := SyncInbox(context.Background(), pollOpts)
	if err != nil {
		t.Fatalf("poll failed job failed: %v", err)
	}
	if st3.Finished == nil || !*st3.Finished || st3.Success == nil || *st3.Success || st3.Error != "oauth token expired" {
		t.Fatalf("unexpected failed job status: %+v", st3)
	}

	// 5. Missing/nonexistent job_id surfaces clear error without crashing
	missingOpts := baseOpts
	missingOpts.JobID = 999
	if _, err := SyncInbox(context.Background(), missingOpts); err == nil || !strings.Contains(err.Error(), "job not found") {
		t.Fatalf("expected missing job_id error, got: %v", err)
	}

	// 6. Invalid job_id values are rejected
	for _, badJobID := range []any{0, -5, "bad/id", 1.5} {
		badOpts := baseOpts
		badOpts.JobID = badJobID
		if _, err := SyncInbox(context.Background(), badOpts); err == nil {
			t.Fatalf("expected invalid job_id %#v to be rejected", badJobID)
		}
	}

	// 7. Un-derivable sync_url without explicit StatusURL returns clear error when polling job_id
	customPathOpts := baseOpts
	customPathOpts.URL = srv.URL + "/webhook/trigger"
	customPathOpts.JobID = 42
	if _, err := SyncInbox(context.Background(), customPathOpts); err == nil || !strings.Contains(err.Error(), "sync_status_url is not configured") {
		t.Fatalf("expected underivable status URL error, got: %v", err)
	}
}

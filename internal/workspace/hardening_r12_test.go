package workspace

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSyncInboxParsesLargeJSONResponseBeyondPreviewLimit(t *testing.T) {
	padding := strings.Repeat("x", maxSyncRespPreview+2048)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sync/copy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"padding": padding,
				"jobid":   4242,
			})
		case "/job/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"output":   padding,
				"finished": true,
				"success":  true,
				"duration": 12.5,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Async trigger response > 4 KiB still extracts jobid while keeping ResponsePreview bounded.
	triggerRes, err := SyncInbox(context.Background(), SyncInboxOptions{
		URL:        srv.URL + "/sync/copy",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("SyncInbox trigger: %v", err)
	}
	if !triggerRes.Async || triggerRes.JobID != int64(4242) {
		t.Fatalf("expected async jobid=4242 from >4KiB JSON, got async=%v job_id=%#v", triggerRes.Async, triggerRes.JobID)
	}
	if len(triggerRes.ResponsePreview) > maxSyncRespPreview {
		t.Fatalf("ResponsePreview length %d exceeds maxSyncRespPreview %d", len(triggerRes.ResponsePreview), maxSyncRespPreview)
	}

	// 2. Job status response > 4 KiB still parses finished/success/duration accurately.
	statusRes, err := SyncInbox(context.Background(), SyncInboxOptions{
		URL:        srv.URL + "/sync/copy",
		JobID:      4242,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("SyncInbox status: %v", err)
	}
	if statusRes.Finished == nil || !*statusRes.Finished {
		t.Fatalf("expected finished=true from >4KiB status JSON, got %#v", statusRes.Finished)
	}
	if statusRes.Success == nil || !*statusRes.Success {
		t.Fatalf("expected success=true from >4KiB status JSON, got %#v", statusRes.Success)
	}
	if statusRes.DurationSec == nil || *statusRes.DurationSec != 12.5 {
		t.Fatalf("expected duration=12.5 from >4KiB status JSON, got %#v", statusRes.DurationSec)
	}
	if len(statusRes.ResponsePreview) > maxSyncRespPreview {
		t.Fatalf("ResponsePreview length %d exceeds maxSyncRespPreview %d", len(statusRes.ResponsePreview), maxSyncRespPreview)
	}
}

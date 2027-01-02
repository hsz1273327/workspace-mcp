package workspace

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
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

func TestSyncInboxJobStatusRejectsEmptyAndMalformedJSON(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "empty", body: ""},
		{name: "malformed", body: "{not-json"},
		{name: "wrong_type_finished", body: `{"finished":"yes"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			_, err := SyncInbox(context.Background(), SyncInboxOptions{
				StatusURL: srv.URL,
				JobID:     42,
			})
			if err == nil {
				t.Fatalf("expected error for %s job status response, got nil", tc.name)
			}
		})
	}
}

func TestSyncInboxRejectsInvalidAsyncJobIDAndHandlesNilContext(t *testing.T) {
	for _, body := range []string{`{"jobid":true}`, `{"jobid":-5}`, `{"jobid":1.5}`, `{"jobid":0}`} {
		if id, ok := extractAsyncJobID([]byte(body)); ok {
			t.Fatalf("extractAsyncJobID(%s) = (%v, true), want false", body, id)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jobid": 123}`))
	}))
	defer srv.Close()

	// Nil context must not panic.
	res, err := SyncInbox(nil, SyncInboxOptions{URL: srv.URL}) //nolint:staticcheck // intentionally verifying nil ctx guard
	if err != nil {
		t.Fatalf("SyncInbox(nil ctx) failed: %v", err)
	}
	if !res.Async || res.JobID != int64(123) {
		t.Fatalf("unexpected async result: %+v", res)
	}
}

func TestValidateAudioBytesStructuralContainersAndNoExtBlocklist(t *testing.T) {
	// 1. Valid WAV renamed to .mov must be accepted (no filename extension blocklist).
	wav := []byte("RIFF\x24\x00\x00\x00WAVEfmt ")
	if mime, err := ValidateAudioBytes("renamed.mov", wav); err != nil || mime != "audio/wav" {
		t.Fatalf("expected WAV renamed to .mov to pass as audio/wav, got mime=%q err=%v", mime, err)
	}

	// 2. Padded WebM (>70 KiB Void element before Tracks) with video TrackType=1 (2-byte VINT size) must be rejected.
	ebmlHeader := []byte{0x1A, 0x45, 0xDF, 0xA3, 0x87, 0x42, 0x82, 0x84, 'w', 'e', 'b', 'm'}
	// Void element: ID 0xEC, 3-byte VINT size for 70000 (0x011170 -> 0x21 0x11 0x70).
	voidElem := append([]byte{0xEC, 0x21, 0x11, 0x70}, bytes.Repeat([]byte{0x00}, 70000)...)
	// TrackEntry (0xAE) containing TrackType (0x83) with 2-byte VINT size 0x40 0x01 and value 0x01 (video).
	trackType := []byte{0x83, 0x40, 0x01, 0x01}
	trackEntry := append([]byte{0xAE, byte(0x80 | len(trackType))}, trackType...)
	tracks := append([]byte{0x16, 0x54, 0xAE, 0x6B, byte(0x80 | len(trackEntry))}, trackEntry...)
	// Segment (0x18538067) with unknown size (0x01FFFFFFFFFFFFFF).
	seg := append([]byte{0x18, 0x53, 0x80, 0x67, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, voidElem...)
	seg = append(seg, tracks...)
	paddedWebMVideo := append(append([]byte{}, ebmlHeader...), seg...)
	if _, err := ValidateAudioBytes("disguised.wav", paddedWebMVideo); err == nil {
		t.Fatal("expected >70 KiB padded WebM video container to be rejected")
	}

	// 3. Padded WebM with audio-only TrackType=2 must be accepted.
	audioTrackType := []byte{0x83, 0x40, 0x01, 0x02}
	audioTrackEntry := append([]byte{0xAE, byte(0x80 | len(audioTrackType))}, audioTrackType...)
	audioTracks := append([]byte{0x16, 0x54, 0xAE, 0x6B, byte(0x80 | len(audioTrackEntry))}, audioTrackEntry...)
	audioSeg := append([]byte{0x18, 0x53, 0x80, 0x67, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, voidElem...)
	audioSeg = append(audioSeg, audioTracks...)
	paddedWebMAudio := append(append([]byte{}, ebmlHeader...), audioSeg...)
	if mime, err := ValidateAudioBytes("clip.webm", paddedWebMAudio); err != nil || mime != "audio/webm" {
		t.Fatalf("expected padded audio-only WebM to pass as audio/webm, got mime=%q err=%v", mime, err)
	}

	// 4. ISO BMFF nested moov -> trak -> mdia -> hdlr("vide") after a free box must be rejected.
	makeBox := func(boxType string, payload []byte) []byte {
		out := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
		copy(out[4:8], boxType)
		copy(out[8:], payload)
		return out
	}
	ftyp := makeBox("ftyp", []byte("M4A \x00\x00\x00\x00M4A "))
	freeBox := makeBox("free", bytes.Repeat([]byte{0}, 2048))
	hdlrVide := makeBox("hdlr", []byte("\x00\x00\x00\x00\x00\x00\x00\x00vide"))
	moov := makeBox("moov", makeBox("trak", makeBox("mdia", hdlrVide)))
	nestedVideoMP4 := append(append(ftyp, freeBox...), moov...)
	if _, err := ValidateAudioBytes("fake.m4a", nestedVideoMP4); err == nil {
		t.Fatal("expected ISO BMFF container with nested vide hdlr to be rejected")
	}
}

func newBatch2TestRepo(t *testing.T) (*Service, string, string) {
	t.Helper()
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/demo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	return NewService(guard), repoDir, security.WorkspaceAlias("github.com/org/demo")
}

func TestApplyPatchRejectsHierarchyCollisionInDryRunAndCommit(t *testing.T) {
	svc, _, alias := newBatch2TestRepo(t)

	patchFileThenDir := strings.Join([]string{
		"diff --git a/a b/a",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/a",
		"@@ -0,0 +1 @@",
		"+file",
		"diff --git a/a/b b/a/b",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/a/b",
		"@@ -0,0 +1 @@",
		"+nested",
		"",
	}, "\n")

	for _, dryRun := range []bool{true, false} {
		if _, err := svc.ApplyPatch(alias, patchFileThenDir, dryRun); err == nil {
			t.Fatalf("ApplyPatch(dryRun=%v) accepted file/dir hierarchy collision", dryRun)
		}
	}

	patchDirThenFile := strings.Join([]string{
		"diff --git a/x/y b/x/y",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/x/y",
		"@@ -0,0 +1 @@",
		"+nested",
		"diff --git a/x b/x",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/x",
		"@@ -0,0 +1 @@",
		"+file",
		"",
	}, "\n")
	for _, dryRun := range []bool{true, false} {
		if _, err := svc.ApplyPatch(alias, patchDirThenFile, dryRun); err == nil {
			t.Fatalf("ApplyPatch(dryRun=%v) accepted reverse dir/file hierarchy collision", dryRun)
		}
	}
}

func TestApplyPatchValidatesOldNoNewlineEOF(t *testing.T) {
	svc, repoDir, alias := newBatch2TestRepo(t)
	if err := os.WriteFile(filepath.Join(repoDir, "eof.txt"), []byte("line1\n"), 0o644); err != nil {
		t.Fatalf("write eof.txt: %v", err)
	}
	// Patch claims old file has NO trailing newline, but eof.txt ends with '\n'.
	patchText := strings.Join([]string{
		"diff --git a/eof.txt b/eof.txt",
		"--- a/eof.txt",
		"+++ b/eof.txt",
		"@@ -1 +1 @@",
		"-line1",
		"\\ No newline at end of file",
		"+line2",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, patchText, true); err == nil {
		t.Fatal("expected ApplyPatch to fail closed when oldNoNewlineEOF contradicts trailing LF")
	}
}

func TestReadFileBytesHandlesMaxInt64WithoutOverflow(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	_, data, err := svc.ReadFileBytes("github.com/org/repo/hello.txt", math.MaxInt64)
	if err != nil || string(data) != "hello" {
		t.Fatalf("ReadFileBytes(MaxInt64) = (%q, %v), want (\"hello\", nil)", string(data), err)
	}
}

func TestSyncInboxRespectsShorterCallerClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, err := SyncInbox(context.Background(), SyncInboxOptions{
		URL:        srv.URL,
		Timeout:    5 * time.Second,
		HTTPClient: &http.Client{Timeout: 40 * time.Millisecond},
	})
	if err == nil {
		t.Fatal("expected shorter caller HTTPClient.Timeout to cancel slow request")
	}
}

package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestValidateAudioBytesMagicDetection(t *testing.T) {
	cases := []struct {
		name     string
		data     []byte
		wantMIME string
	}{
		{name: "wav", data: []byte("RIFF\x24\x00\x00\x00WAVEfmt "), wantMIME: "audio/wav"},
		{name: "ogg", data: []byte("OggS\x00\x02\x00\x00"), wantMIME: "audio/ogg"},
		{name: "flac", data: []byte("fLaC\x00\x00\x00\x22"), wantMIME: "audio/flac"},
		{name: "mp3_id3", data: []byte("ID3\x03\x00\x00\x00\x00\x00\x00"), wantMIME: "audio/mpeg"},
		{name: "mp3_frame", data: []byte{0xFF, 0xFB, 0x90, 0x64}, wantMIME: "audio/mpeg"},
		{name: "aac_adts", data: []byte{0xFF, 0xF1, 0x50, 0x80}, wantMIME: "audio/aac"},
		{name: "m4a", data: []byte("\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00"), wantMIME: "audio/mp4"},
		{name: "webm", data: []byte{0x1A, 0x45, 0xDF, 0xA3, 0x87, 0x42, 0x82, 0x84, 'w', 'e', 'b', 'm'}, wantMIME: "audio/webm"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateAudioBytes(tc.name, tc.data)
			if err != nil {
				t.Fatalf("ValidateAudioBytes(%s) failed: %v", tc.name, err)
			}
			if got != tc.wantMIME {
				t.Fatalf("ValidateAudioBytes(%s) = %q, want %q", tc.name, got, tc.wantMIME)
			}
		})
	}

	for _, bad := range [][]byte{
		nil,
		[]byte("<html><script>alert(1)</script></html>"),
		[]byte("<svg xmlns='http://www.w3.org/2000/svg'/>"),
		[]byte("plain text notes"),
		[]byte{0xFF, 0xD8, 0xFF, 0xE0}, // JPEG should not match audio
	} {
		if _, err := ValidateAudioBytes("bad", bad); err == nil {
			t.Fatalf("expected ValidateAudioBytes to reject %x", bad)
		}
	}
}

func TestReadAudioValidationAndAlias(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "example", "demo")
	if err := os.MkdirAll(filepath.Join(repoDir, "audio"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	wavBytes := []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(repoDir, "audio", "sfx.wav"), wavBytes, 0o600); err != nil {
		t.Fatalf("write wav: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "audio", "fake.mp3"), []byte("not audio"), 0o600); err != nil {
		t.Fatalf("write fake: %v", err)
	}
	oversized := filepath.Join(repoDir, "audio", "huge.wav")
	if err := os.WriteFile(oversized, wavBytes, 0o600); err != nil {
		t.Fatalf("write oversized: %v", err)
	}
	if err := os.Truncate(oversized, MaxReadAudioBytes+1); err != nil {
		t.Fatalf("truncate oversized: %v", err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/example/demo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	alias := security.WorkspaceAlias("github.com/example/demo")

	res, err := svc.ReadAudio(alias + "/audio/sfx.wav")
	if err != nil {
		t.Fatalf("ReadAudio via alias failed: %v", err)
	}
	if res.MIMEType != "audio/wav" || res.Source != "workspace" || res.SizeBytes != int64(len(wavBytes)) {
		t.Fatalf("unexpected ReadAudio result: %+v", res)
	}

	for _, bad := range []string{
		alias + "/audio/fake.mp3",
		alias + "/audio/huge.wav",
		alias + "/audio/missing.wav",
	} {
		if _, err := svc.ReadAudio(bad); err == nil {
			t.Errorf("expected ReadAudio(%q) to fail", bad)
		}
	}
}

func TestValidateMediaBytesAndReadMedia(t *testing.T) {
	pngMagic := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde")
	wavMagic := []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00")

	mt, mime, err := ValidateMediaBytes("shot.png", pngMagic)
	if err != nil || mt != "image" || mime != "image/png" {
		t.Fatalf("ValidateMediaBytes(png) = (%q, %q, %v), want (image, image/png, nil)", mt, mime, err)
	}
	mt, mime, err = ValidateMediaBytes("sfx.wav", wavMagic)
	if err != nil || mt != "audio" || mime != "audio/wav" {
		t.Fatalf("ValidateMediaBytes(wav) = (%q, %q, %v), want (audio, audio/wav, nil)", mt, mime, err)
	}
	if _, _, err := ValidateMediaBytes("bad.svg", []byte("<svg xmlns='http://www.w3.org/2000/svg'/>")); err == nil {
		t.Fatal("expected ValidateMediaBytes to reject SVG")
	}

	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "example", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "img.png"), pngMagic, 0o600); err != nil {
		t.Fatalf("write png: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "sfx.wav"), wavMagic, 0o600); err != nil {
		t.Fatalf("write wav: %v", err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/example/demo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	alias := security.WorkspaceAlias("github.com/example/demo")

	imgRes, err := svc.ReadMedia(alias + "/img.png")
	if err != nil || imgRes.MediaType != "image" || imgRes.MIMEType != "image/png" {
		t.Fatalf("ReadMedia(img.png) = (%+v, %v)", imgRes, err)
	}
	audRes, err := svc.ReadMedia(alias + "/sfx.wav")
	if err != nil || audRes.MediaType != "audio" || audRes.MIMEType != "audio/wav" {
		t.Fatalf("ReadMedia(sfx.wav) = (%+v, %v)", audRes, err)
	}
}

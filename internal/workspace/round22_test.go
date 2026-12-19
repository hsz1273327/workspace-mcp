package workspace

import "testing"

func TestValidateAudioBytes_RejectsVideoMP4MKVAndWebM(t *testing.T) {
	// 1. MP4 with generic isom brand and video hdlr box ("vide").
	mp4Video := append([]byte("\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41"), []byte("\x00\x00\x00\x20hdlr\x00\x00\x00\x00\x00\x00\x00\x00vide")...)
	if _, err := ValidateAudioBytes("clip.mp4", mp4Video); err == nil {
		t.Fatal("expected MP4 video container with vide handler to be rejected")
	}

	// 2. Generic ftyp isom with no audio handler or audio-compatible brand must be rejected.
	mp4Generic := []byte("\x00\x00\x00\x14ftypisom\x00\x00\x02\x00isom")
	if _, err := ValidateAudioBytes("movie.mp4", mp4Generic); err == nil {
		t.Fatal("expected generic isom MP4 without audio handler/brand to be rejected")
	}

	// 3. Audio-only MP4 with soun handler must be accepted.
	mp4Audio := append([]byte("\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41"), []byte("\x00\x00\x00\x20hdlr\x00\x00\x00\x00\x00\x00\x00\x00soun")...)
	if mime, err := ValidateAudioBytes("track.mp4", mp4Audio); err != nil || mime != "audio/mp4" {
		t.Fatalf("expected audio-only MP4 with soun handler to pass as audio/mp4, got mime=%q err=%v", mime, err)
	}

	// 4. Matroska video container must be rejected.
	mkv := append([]byte{0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82, 0x88}, []byte("matroska")...)
	if _, err := ValidateAudioBytes("clip.mkv", mkv); err == nil {
		t.Fatal("expected Matroska container to be rejected")
	}

	// 5. WebM container with VP9 video codec must be rejected.
	webmVideo := append([]byte{0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82, 0x84}, []byte("webm...V_VP9")...)
	if _, err := ValidateAudioBytes("clip.webm", webmVideo); err == nil {
		t.Fatal("expected WebM video container with V_VP9 codec to be rejected")
	}
}

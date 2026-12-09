package workspace

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// MaxReadImageBytes is the 5 MiB cap for MCP ImageContent reads.
	MaxReadImageBytes = 5 * 1024 * 1024
	// MaxReadAudioBytes is the 5 MiB cap for MCP AudioContent reads.
	MaxReadAudioBytes = 5 * 1024 * 1024
)

// ReadAudioResult holds validated audio bytes and metadata returned by ReadAudio.
type ReadAudioResult struct {
	Path      string `json:"path"`
	Project   string `json:"project,omitempty"`
	Alias     string `json:"alias,omitempty"`
	Source    string `json:"source,omitempty"`
	MIMEType  string `json:"mime_type"`
	SizeBytes int64  `json:"size_bytes"`
	Data      []byte `json:"-"`
}

// ValidateImageBytes verifies size bounds and magic bytes for MCP ImageContent reads
// (strictly PNG, JPEG, WebP, or GIF; rejects SVG and non-raster files).
func ValidateImageBytes(label string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("image file %q is empty", label)
	}
	if int64(len(data)) > MaxReadImageBytes {
		return "", fmt.Errorf("image file %q exceeds maximum readable size of %d bytes", label, MaxReadImageBytes)
	}
	mimeType := http.DetectContentType(data)
	switch mimeType {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return mimeType, nil
	default:
		return "", fmt.Errorf("file %q has unsupported media type %q (only PNG, JPEG, WebP, and GIF are allowed)", label, mimeType)
	}
}

// ValidateAudioBytes verifies size bounds and magic bytes for MCP AudioContent reads
// (strictly WAV, MP3, OGG, FLAC, M4A/MP4 audio, AAC ADTS, or WebM audio).
func ValidateAudioBytes(label string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("audio file %q is empty", label)
	}
	if int64(len(data)) > MaxReadAudioBytes {
		return "", fmt.Errorf("audio file %q exceeds maximum readable size of %d bytes", label, MaxReadAudioBytes)
	}
	mimeType := detectAudioMIME(data)
	if mimeType == "" {
		return "", fmt.Errorf("file %q has unsupported audio format (supported: WAV, MP3, OGG, FLAC, M4A/MP4, AAC, WebM)", label)
	}
	return mimeType, nil
}

func detectAudioMIME(data []byte) string {
	// WAV: RIFF....WAVE
	if len(data) >= 12 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WAVE")) {
		return "audio/wav"
	}
	// OGG: OggS
	if len(data) >= 4 && bytes.Equal(data[0:4], []byte("OggS")) {
		return "audio/ogg"
	}
	// FLAC: fLaC
	if len(data) >= 4 && bytes.Equal(data[0:4], []byte("fLaC")) {
		return "audio/flac"
	}
	// WebM / Matroska EBML header
	if len(data) >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3 {
		return "audio/webm"
	}
	// MP3 with ID3v2 tag
	if len(data) >= 3 && bytes.Equal(data[0:3], []byte("ID3")) {
		return "audio/mpeg"
	}
	// M4A / MP4 audio (ISO BMFF ftyp box)
	if len(data) >= 12 && bytes.Equal(data[4:8], []byte("ftyp")) {
		brand := string(data[8:12])
		switch brand {
		case "M4A ", "M4B ", "mp41", "mp42", "isom", "dash":
			return "audio/mp4"
		}
	}
	// AAC ADTS frame sync: 12-bit 0xFFF syncword + layer bits == 00
	if len(data) >= 2 && data[0] == 0xFF && (data[1]&0xF6) == 0xF0 {
		return "audio/aac"
	}
	// Raw MP3 frame sync: 11-bit syncword (0xFFE0), MPEG version != reserved (01), layer != reserved (00)
	if len(data) >= 2 && data[0] == 0xFF && (data[1]&0xE0) == 0xE0 {
		versionBits := (data[1] >> 3) & 0x03
		layerBits := (data[1] >> 1) & 0x03
		if versionBits != 0x01 && layerBits != 0x00 {
			return "audio/mpeg"
		}
	}
	return ""
}

// ReadAudio reads a bounded audio file (WAV, MP3, OGG, FLAC, M4A/MP4, AAC, or WebM up to 5 MiB)
// inside the workspace boundary and verifies its MIME type from magic bytes.
func (s *Service) ReadAudio(target string) (*ReadAudioResult, error) {
	resolved, err := s.guard.Resolve(target)
	if err != nil {
		return nil, err
	}
	stat, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("stat audio %q: %w", target, err)
	}
	if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", target)
	}
	if stat.Size() == 0 {
		return nil, fmt.Errorf("audio file %q is empty", target)
	}
	if stat.Size() > MaxReadAudioBytes {
		return nil, fmt.Errorf("audio file %q exceeds maximum readable size of %d bytes", target, MaxReadAudioBytes)
	}

	f, err := os.Open(resolved)
	if err != nil {
		return nil, fmt.Errorf("open audio %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, MaxReadAudioBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read audio %q: %w", target, err)
	}
	mimeType, err := ValidateAudioBytes(target, data)
	if err != nil {
		return nil, err
	}

	rel, relErr := filepath.Rel(s.guard.Root(), resolved)
	if relErr != nil {
		rel = resolved
	}
	project := s.guard.ProjectID(resolved)
	alias := ""
	if project != "" {
		alias = security.WorkspaceAlias(project)
	}

	return &ReadAudioResult{
		Path:      filepath.ToSlash(rel),
		Project:   project,
		Alias:     alias,
		Source:    "workspace",
		MIMEType:  mimeType,
		SizeBytes: int64(len(data)),
		Data:      data,
	}, nil
}

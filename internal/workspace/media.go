package workspace

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// MaxReadMediaBytes is the 5 MiB cap for MCP ImageContent/AudioContent reads.
	MaxReadMediaBytes = 5 * 1024 * 1024
	// MaxReadImageBytes is the 5 MiB cap for MCP ImageContent reads.
	MaxReadImageBytes = MaxReadMediaBytes
	// MaxReadAudioBytes is the 5 MiB cap for MCP AudioContent reads.
	MaxReadAudioBytes = MaxReadMediaBytes
)

// ReadMediaResult holds validated image or audio bytes and metadata returned by ReadMedia.
type ReadMediaResult struct {
	Path      string `json:"path"`
	Project   string `json:"project,omitempty"`
	Alias     string `json:"alias,omitempty"`
	Source    string `json:"source,omitempty"`
	MediaType string `json:"media_type"`
	MIMEType  string `json:"mime_type"`
	SizeBytes int64  `json:"size_bytes"`
	Data      []byte `json:"-"`
}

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
		return "", errcode.New(errcode.InvalidParams, fmt.Sprintf("image file %q is empty", label))
	}
	if int64(len(data)) > MaxReadImageBytes {
		return "", errcode.New(errcode.InvalidParams, fmt.Sprintf("image file %q exceeds maximum readable size of %d bytes", label, MaxReadImageBytes))
	}
	mimeType := http.DetectContentType(data)
	switch mimeType {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return mimeType, nil
	default:
		return "", errcode.New(errcode.InvalidParams, fmt.Sprintf("file %q has unsupported media type %q (only PNG, JPEG, WebP, and GIF are allowed)", label, mimeType))
	}
}

// ValidateAudioBytes verifies size bounds and magic bytes for MCP AudioContent reads
// (strictly WAV, MP3, OGG, FLAC, M4A/MP4 audio, AAC ADTS, or WebM audio).
func ValidateAudioBytes(label string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", errcode.New(errcode.InvalidParams, fmt.Sprintf("audio file %q is empty", label))
	}
	if int64(len(data)) > MaxReadAudioBytes {
		return "", errcode.New(errcode.InvalidParams, fmt.Sprintf("audio file %q exceeds maximum readable size of %d bytes", label, MaxReadAudioBytes))
	}
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(label))) {
	case ".m4v", ".mov", ".mkv", ".avi", ".wmv", ".flv":
		return "", errcode.New(errcode.InvalidParams, fmt.Sprintf("file %q has unsupported video extension (read_media supports images and audio only)", label))
	}
	mimeType := detectAudioMIME(data)
	if mimeType == "" {
		return "", errcode.New(errcode.InvalidParams, fmt.Sprintf("file %q has unsupported audio format (supported: WAV, MP3, OGG, FLAC, M4A/MP4, AAC, WebM)", label))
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
	// WebM EBML header (reject Matroska video containers and WebM files containing video tracks)
	if len(data) >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3 {
		if !isEBMLVideoContainer(data) {
			return "audio/webm"
		}
		return ""
	}
	// MP3 with ID3v2 tag
	if len(data) >= 3 && bytes.Equal(data[0:3], []byte("ID3")) {
		return "audio/mpeg"
	}
	// M4A / MP4 audio (ISO BMFF ftyp box; reject containers carrying video tracks)
	if len(data) >= 12 && bytes.Equal(data[4:8], []byte("ftyp")) {
		if hasISOBMFFHandler(data, "vide") {
			return ""
		}
		brand := string(data[8:12])
		switch brand {
		case "M4A ", "M4B ":
			return "audio/mp4"
		case "mp41", "mp42", "isom", "dash":
			if hasISOBMFFHandler(data, "soun") || hasISOBMFFCompatibleAudioBrand(data) {
				return "audio/mp4"
			}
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

// ValidateMediaBytes verifies size bounds and magic bytes for MCP read_media
// (strictly raster images: PNG, JPEG, WebP, GIF; or audio: WAV, MP3, OGG, FLAC, M4A/MP4, AAC, WebM).
// Returns mediaType ("image" or "audio") and detected MIME type.
func ValidateMediaBytes(label string, data []byte) (string, string, error) {
	if len(data) == 0 {
		return "", "", errcode.New(errcode.InvalidParams, fmt.Sprintf("media file %q is empty", label))
	}
	if int64(len(data)) > MaxReadMediaBytes {
		return "", "", errcode.New(errcode.InvalidParams, fmt.Sprintf("media file %q exceeds maximum readable size of %d bytes", label, MaxReadMediaBytes))
	}
	mimeType := http.DetectContentType(data)
	switch mimeType {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return "image", mimeType, nil
	}
	if audioMIME := detectAudioMIME(data); audioMIME != "" {
		return "audio", audioMIME, nil
	}
	return "", "", errcode.New(errcode.InvalidParams, fmt.Sprintf("file %q has unsupported media type %q (supported images: PNG, JPEG, WebP, GIF; supported audio: WAV, MP3, OGG, FLAC, M4A/MP4, AAC, WebM)", label, mimeType))
}

// ReadMedia reads a bounded raster image or audio file (up to 5 MiB) inside the
// workspace boundary and verifies its media type and MIME type from magic bytes.
func (s *Service) ReadMedia(target string) (*ReadMediaResult, error) {
	f, resolved, err := s.guard.Open(target)
	if err != nil {
		return nil, fmt.Errorf("open media %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat media %q: %w", target, err)
	}
	if !stat.Mode().IsRegular() {
		return nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("path %q is not a regular file", target))
	}
	if stat.Size() == 0 {
		return nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("media file %q is empty", target))
	}
	if stat.Size() > MaxReadMediaBytes {
		return nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("media file %q exceeds maximum readable size of %d bytes", target, MaxReadMediaBytes))
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxReadMediaBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read media %q: %w", target, err)
	}
	mediaType, mimeType, err := ValidateMediaBytes(target, data)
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

	return &ReadMediaResult{
		Path:      filepath.ToSlash(rel),
		Project:   project,
		Alias:     alias,
		Source:    "workspace",
		MediaType: mediaType,
		MIMEType:  mimeType,
		SizeBytes: int64(len(data)),
		Data:      data,
	}, nil
}

// ReadAudio reads a bounded audio file (WAV, MP3, OGG, FLAC, M4A/MP4, AAC, or WebM up to 5 MiB)
// inside the workspace boundary and verifies its MIME type from magic bytes.
func (s *Service) ReadAudio(target string) (*ReadAudioResult, error) {
	f, resolved, err := s.guard.Open(target)
	if err != nil {
		return nil, fmt.Errorf("open audio %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat audio %q: %w", target, err)
	}
	if !stat.Mode().IsRegular() {
		return nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("path %q is not a regular file", target))
	}
	if stat.Size() == 0 {
		return nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("audio file %q is empty", target))
	}
	if stat.Size() > MaxReadAudioBytes {
		return nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("audio file %q exceeds maximum readable size of %d bytes", target, MaxReadAudioBytes))
	}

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

func isEBMLVideoContainer(data []byte) bool {
	// Inspect a bounded prefix for Matroska DocType or WebM/Matroska video track/codec markers.
	probe := data
	if len(probe) > 65536 {
		probe = probe[:65536]
	}
	headerPrefix := probe
	if len(headerPrefix) > 256 {
		headerPrefix = headerPrefix[:256]
	}
	if bytes.Contains(headerPrefix, []byte("matroska")) {
		return true
	}
	// EBML TrackType element: ID 0x83, size 0x81 (1 byte), value 0x01 (video).
	if bytes.Contains(probe, []byte{0x83, 0x81, 0x01}) {
		return true
	}
	for _, codec := range [][]byte{
		[]byte("V_VP8"),
		[]byte("V_VP9"),
		[]byte("V_AV1"),
		[]byte("V_MPEG4"),
		[]byte("V_MS/VFW"),
		[]byte("V_THEORA"),
	} {
		if bytes.Contains(probe, codec) {
			return true
		}
	}
	return false
}

func hasISOBMFFHandler(data []byte, handlerType string) bool {
	if len(handlerType) != 4 {
		return false
	}
	needle := []byte("hdlr")
	target := []byte(handlerType)
	search := data
	for {
		idx := bytes.Index(search, needle)
		if idx < 0 {
			return false
		}
		// ISO BMFF hdlr box payload: "hdlr" (4) + version/flags (4) + pre_defined (4) + handler_type (4).
		if idx+16 <= len(search) && bytes.Equal(search[idx+12:idx+16], target) {
			return true
		}
		search = search[idx+4:]
	}
}

func hasISOBMFFCompatibleAudioBrand(data []byte) bool {
	if len(data) < 16 {
		return false
	}
	boxSize := int(data[0])<<24 | int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if boxSize < 16 || boxSize > len(data) || boxSize > 1024 {
		return false
	}
	for off := 16; off+4 <= boxSize; off += 4 {
		compat := string(data[off : off+4])
		if compat == "M4A " || compat == "M4B " {
			return true
		}
	}
	return false
}

package workspace

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"path/filepath"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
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
	// WebM EBML container (structural EBML parser; rejects Matroska and video tracks)
	if len(data) >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3 {
		if isWebMAudioOnlyContainer(data) {
			return "audio/webm"
		}
		return ""
	}
	// MP3 with ID3v2 tag
	if len(data) >= 3 && bytes.Equal(data[0:3], []byte("ID3")) {
		return "audio/mpeg"
	}
	// M4A / MP4 audio (structural ISO BMFF box walker; rejects containers carrying video tracks)
	if len(data) >= 12 && bytes.Equal(data[4:8], []byte("ftyp")) {
		info, ok := inspectISOBMFF(data)
		if !ok || info.hasVideoTrack {
			return ""
		}
		switch info.majorBrand {
		case "M4A ", "M4B ":
			return "audio/mp4"
		case "mp41", "mp42", "isom", "dash":
			if info.hasAudioTrack || info.hasAudioBrand {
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
	alias := s.safeAlias(project)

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
	alias := s.safeAlias(project)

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

type isobmffInfo struct {
	majorBrand    string
	hasAudioBrand bool
	hasVideoTrack bool
	hasAudioTrack bool
}

const (
	maxISOBMFFBoxes = 1024
	maxISOBMFFDepth = 6
)

func inspectISOBMFF(data []byte) (isobmffInfo, bool) {
	var info isobmffInfo
	var visited int
	walkISOBMFFBoxes(data, 0, &visited, &info)
	if info.majorBrand == "" {
		return isobmffInfo{}, false
	}
	return info, true
}

func walkISOBMFFBoxes(buf []byte, depth int, visited *int, info *isobmffInfo) {
	if depth > maxISOBMFFDepth {
		return
	}
	off := 0
	for off+8 <= len(buf) && *visited < maxISOBMFFBoxes {
		*visited++
		size32 := uint64(buf[off])<<24 | uint64(buf[off+1])<<16 | uint64(buf[off+2])<<8 | uint64(buf[off+3])
		boxType := string(buf[off+4 : off+8])
		hdrSize := uint64(8)
		boxSize := size32
		switch size32 {
		case 0:
			boxSize = uint64(len(buf) - off)
		case 1:
			if off+16 > len(buf) {
				return
			}
			boxSize = uint64(buf[off+8])<<56 | uint64(buf[off+9])<<48 |
				uint64(buf[off+10])<<40 | uint64(buf[off+11])<<32 |
				uint64(buf[off+12])<<24 | uint64(buf[off+13])<<16 |
				uint64(buf[off+14])<<8 | uint64(buf[off+15])
			hdrSize = 16
		}
		if boxSize < hdrSize {
			return
		}
		end := off + int(boxSize)
		if boxSize > uint64(len(buf)-off) {
			// Allow inspecting a truncated trailing box (e.g. partial ftyp/hdlr header)
			// then stop walking further siblings.
			end = len(buf)
		}
		payload := buf[off+int(hdrSize) : end]
		switch boxType {
		case "ftyp":
			if info.majorBrand == "" && len(payload) >= 4 {
				info.majorBrand = string(payload[0:4])
				for c := 8; c+4 <= len(payload); c += 4 {
					compat := string(payload[c : c+4])
					if compat == "M4A " || compat == "M4B " {
						info.hasAudioBrand = true
					}
				}
			}
		case "hdlr":
			// FullBox: version/flags (4) + pre_defined (4) + handler_type (4).
			if len(payload) >= 12 {
				switch string(payload[8:12]) {
				case "vide":
					info.hasVideoTrack = true
				case "soun":
					info.hasAudioTrack = true
				}
			}
		case "moov", "trak", "mdia", "edts", "udta":
			walkISOBMFFBoxes(payload, depth+1, visited, info)
		case "meta":
			if len(payload) > 4 {
				walkISOBMFFBoxes(payload[4:], depth+1, visited, info)
			}
		}
		if end <= off || boxSize > uint64(len(buf)-off) {
			return
		}
		off = end
	}
}

const (
	ebmlIDHeader     = 0x1A45DFA3
	ebmlIDDocType    = 0x4282
	ebmlIDSegment    = 0x18538067
	ebmlIDTracks     = 0x1654AE6B
	ebmlIDTrackEntry = 0xAE
	ebmlIDTrackType  = 0x83
	ebmlIDCodecID    = 0x86

	maxEBMLElements = 2048
)

func isWebMAudioOnlyContainer(data []byte) bool {
	// Require a valid EBML Header element whose DocType is strictly "webm".
	id, n := readEBMLID(data)
	if n == 0 || id != ebmlIDHeader {
		return false
	}
	size, sn, unknown := readEBMLSize(data[n:])
	if sn == 0 || unknown {
		return false
	}
	hdrStart := n + sn
	if size > uint64(len(data)-hdrStart) {
		return false
	}
	hdrEnd := hdrStart + int(size)
	docType, ok := readEBMLDocType(data[hdrStart:hdrEnd])
	if !ok || docType != "webm" {
		return false
	}

	// Walk Segment -> Tracks -> TrackEntry to reject any video track or video codec,
	// jumping cleanly across Void/SeekHead/Cluster payloads of arbitrary size.
	rest := data[hdrEnd:]
	visited := 0
	for len(rest) > 0 && visited < maxEBMLElements {
		visited++
		elemID, idLen := readEBMLID(rest)
		if idLen == 0 {
			break
		}
		elemSize, szLen, isUnknown := readEBMLSize(rest[idLen:])
		if szLen == 0 {
			break
		}
		bodyStart := idLen + szLen
		var body []byte
		var next int
		if isUnknown || elemSize > uint64(len(rest)-bodyStart) {
			body = rest[bodyStart:]
			next = len(rest)
		} else {
			body = rest[bodyStart : bodyStart+int(elemSize)]
			next = bodyStart + int(elemSize)
		}
		if elemID == ebmlIDSegment {
			if ebmlSegmentHasVideo(body, &visited) {
				return false
			}
			break
		}
		rest = rest[next:]
	}
	return true
}

func readEBMLDocType(hdr []byte) (string, bool) {
	off := 0
	for off < len(hdr) {
		id, idLen := readEBMLID(hdr[off:])
		if idLen == 0 {
			return "", false
		}
		size, szLen, unknown := readEBMLSize(hdr[off+idLen:])
		if szLen == 0 || unknown || size > uint64(len(hdr)-(off+idLen+szLen)) {
			return "", false
		}
		bodyStart := off + idLen + szLen
		bodyEnd := bodyStart + int(size)
		if id == ebmlIDDocType {
			return string(bytes.TrimRight(hdr[bodyStart:bodyEnd], "\x00")), true
		}
		off = bodyEnd
	}
	return "", false
}

func ebmlSegmentHasVideo(seg []byte, visited *int) bool {
	off := 0
	for off < len(seg) && *visited < maxEBMLElements {
		*visited++
		id, idLen := readEBMLID(seg[off:])
		if idLen == 0 {
			return false
		}
		size, szLen, unknown := readEBMLSize(seg[off+idLen:])
		if szLen == 0 {
			return false
		}
		bodyStart := off + idLen + szLen
		var bodyEnd int
		if unknown || size > uint64(len(seg)-bodyStart) {
			bodyEnd = len(seg)
		} else {
			bodyEnd = bodyStart + int(size)
		}
		if id == ebmlIDTracks {
			if ebmlTracksHasVideo(seg[bodyStart:bodyEnd], visited) {
				return true
			}
		}
		if unknown || bodyEnd <= off {
			return false
		}
		off = bodyEnd
	}
	return false
}

func ebmlTracksHasVideo(tracks []byte, visited *int) bool {
	off := 0
	for off < len(tracks) && *visited < maxEBMLElements {
		*visited++
		id, idLen := readEBMLID(tracks[off:])
		if idLen == 0 {
			return false
		}
		size, szLen, unknown := readEBMLSize(tracks[off+idLen:])
		if szLen == 0 {
			return false
		}
		bodyStart := off + idLen + szLen
		var bodyEnd int
		if unknown || size > uint64(len(tracks)-bodyStart) {
			bodyEnd = len(tracks)
		} else {
			bodyEnd = bodyStart + int(size)
		}
		if id == ebmlIDTrackEntry && ebmlTrackEntryIsVideo(tracks[bodyStart:bodyEnd], visited) {
			return true
		}
		if unknown || bodyEnd <= off {
			return false
		}
		off = bodyEnd
	}
	return false
}

func ebmlTrackEntryIsVideo(entry []byte, visited *int) bool {
	off := 0
	for off < len(entry) && *visited < maxEBMLElements {
		*visited++
		id, idLen := readEBMLID(entry[off:])
		if idLen == 0 {
			return false
		}
		size, szLen, unknown := readEBMLSize(entry[off+idLen:])
		if szLen == 0 || unknown || size > uint64(len(entry)-(off+idLen+szLen)) {
			return false
		}
		bodyStart := off + idLen + szLen
		bodyEnd := bodyStart + int(size)
		body := entry[bodyStart:bodyEnd]
		switch id {
		case ebmlIDTrackType:
			var val uint64
			for _, b := range body {
				val = (val << 8) | uint64(b)
			}
			if val == 1 {
				return true
			}
		case ebmlIDCodecID:
			if bytes.HasPrefix(body, []byte("V_")) {
				return true
			}
		}
		off = bodyEnd
	}
	return false
}

func readEBMLID(b []byte) (uint32, int) {
	if len(b) == 0 || b[0] == 0 {
		return 0, 0
	}
	mask := byte(0x80)
	length := 1
	for length <= 4 && (b[0]&mask) == 0 {
		mask >>= 1
		length++
	}
	if length > 4 || length > len(b) {
		return 0, 0
	}
	var id uint32
	for i := 0; i < length; i++ {
		id = (id << 8) | uint32(b[i])
	}
	return id, length
}

func readEBMLSize(b []byte) (uint64, int, bool) {
	if len(b) == 0 || b[0] == 0 {
		return 0, 0, false
	}
	mask := byte(0x80)
	length := 1
	for length <= 8 && (b[0]&mask) == 0 {
		mask >>= 1
		length++
	}
	if length > 8 || length > len(b) {
		return 0, 0, false
	}
	val := uint64(b[0] &^ mask)
	allOnes := uint64(mask - 1)
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(b[i])
		allOnes = (allOnes << 8) | 0xFF
	}
	return val, length, val == allOnes
}

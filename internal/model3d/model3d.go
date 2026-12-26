// Package model3d provides shared Layer 0 3D model MIME classification and
// self-contained validation (zero external network/file dependencies, no WASM
// compression extensions) used by internal/preview and sideload 3D exporters.
package model3d

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	MIMEGLB   = "model/gltf-binary"
	MIMEGLTF  = "model/gltf+json"
	MIMESTL   = "model/stl"
	MIMEOBJ   = "model/obj"
	MIMEBlend = "application/x-blender"

	glbMagic     = 0x46546C67 // "glTF" little-endian
	glbChunkJSON = 0x4E4F534A // "JSON" little-endian
	glbHeaderLen = 12
)

// DetectMIME returns the standard MIME type for supported 3D model extensions.
func DetectMIME(filename string) (string, bool) {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(filename))) {
	case ".glb":
		return MIMEGLB, true
	case ".gltf":
		return MIMEGLTF, true
	case ".stl":
		return MIMESTL, true
	case ".obj":
		return MIMEOBJ, true
	case ".blend":
		return MIMEBlend, true
	default:
		return "", false
	}
}

// IsViewerSupported reports whether filename has an extension rendered by the
// embedded zero-CDN 3D browser viewer (.glb, .gltf, .stl, .obj).
func IsViewerSupported(filename string) bool {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(filename))) {
	case ".glb", ".gltf", ".stl", ".obj":
		return true
	default:
		return false
	}
}

// ValidateSelfContained enforces the zero-external-network and zero-WASM
// contract for 3D viewer artifacts:
//   - .glb / .gltf: glTF 2.x only, no external buffer/image URIs (only omitted or data:),
//     no WASM-dependent mesh compression extensions (Draco / Meshopt).
//   - .obj: rejects mtllib directives that reference external material/texture files.
//   - .stl: requires valid non-empty ASCII or binary STL payload.
//   - .blend: rejected for browser viewer (download-only).
func ValidateSelfContained(filename string, data []byte) error {
	if len(data) == 0 {
		return errors.New("3D model payload is empty")
	}
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	switch ext {
	case ".glb":
		return validateGLB(data)
	case ".gltf":
		return validateGLTFJSON(data)
	case ".obj":
		return validateOBJ(data)
	case ".stl":
		return validateSTL(data)
	case ".blend":
		return errors.New(".blend files are not supported by the browser 3D viewer")
	default:
		return fmt.Errorf("unsupported 3D viewer extension %q", ext)
	}
}

func validateGLB(data []byte) error {
	if len(data) < glbHeaderLen+8 {
		return errors.New("invalid GLB: truncated header")
	}
	magic := binary.LittleEndian.Uint32(data[0:4])
	version := binary.LittleEndian.Uint32(data[4:8])
	totalLen := binary.LittleEndian.Uint32(data[8:12])
	if magic != glbMagic {
		return errors.New("invalid GLB: bad magic header")
	}
	if version != 2 {
		return fmt.Errorf("unsupported GLB version %d (only glTF 2.x is supported)", version)
	}
	if int(totalLen) > len(data) || totalLen < glbHeaderLen+8 {
		return errors.New("invalid GLB: declared length out of bounds")
	}
	chunkLen := binary.LittleEndian.Uint32(data[12:16])
	chunkType := binary.LittleEndian.Uint32(data[16:20])
	if chunkType != glbChunkJSON {
		return errors.New("invalid GLB: first chunk must be JSON")
	}
	if uint64(glbHeaderLen+8)+uint64(chunkLen) > uint64(totalLen) {
		return errors.New("invalid GLB: JSON chunk exceeds container length")
	}
	return validateGLTFJSON(data[20 : 20+chunkLen])
}

type gltfDocument struct {
	Asset struct {
		Version string `json:"version"`
	} `json:"asset"`
	ExtensionsUsed     []string `json:"extensionsUsed"`
	ExtensionsRequired []string `json:"extensionsRequired"`
	Buffers            []struct {
		URI string `json:"uri"`
	} `json:"buffers"`
	Images []struct {
		URI string `json:"uri"`
	} `json:"images"`
}

func validateGLTFJSON(raw []byte) error {
	var doc gltfDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("invalid glTF JSON: %w", err)
	}
	ver := strings.TrimSpace(doc.Asset.Version)
	if !strings.HasPrefix(ver, "2.") {
		return fmt.Errorf("unsupported glTF asset.version %q (only 2.x is supported)", ver)
	}
	for _, extName := range append(append([]string(nil), doc.ExtensionsUsed...), doc.ExtensionsRequired...) {
		lower := strings.ToLower(strings.TrimSpace(extName))
		//Why: Zero-WASM sandbox CSP forbids WebAssembly decoders (Draco / Meshopt).
		if strings.Contains(lower, "draco") || strings.Contains(lower, "meshopt") {
			return fmt.Errorf("unsupported WASM compression extension %q", extName)
		}
	}
	for i, buf := range doc.Buffers {
		if err := validateSelfContainedURI("buffer", i, buf.URI); err != nil {
			return err
		}
	}
	for i, img := range doc.Images {
		if err := validateSelfContainedURI("image", i, img.URI); err != nil {
			return err
		}
	}
	return nil
}

func validateSelfContainedURI(kind string, idx int, rawURI string) error {
	uri := strings.TrimSpace(rawURI)
	if uri == "" {
		return nil
	}
	//Why: Only inline data: URIs are self-contained; relative paths and remote URLs
	// would trigger external fetches blocked by the zero-CDN viewer CSP.
	if !strings.HasPrefix(strings.ToLower(uri), "data:") {
		return fmt.Errorf("glTF %s[%d] references external URI %q", kind, idx, uri)
	}
	return nil
}

func validateOBJ(data []byte) error {
	lines := bytes.Split(data, []byte("\n"))
	for i, line := range lines {
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 && strings.EqualFold(fields[0], "mtllib") {
			//Why: Reject external material library references to preserve zero-external-fetch invariant.
			return fmt.Errorf("OBJ line %d references external mtllib", i+1)
		}
	}
	return nil
}

func validateSTL(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("STL payload is empty")
	}
	// Binary STL has an 80-byte header + 4-byte uint32 triangle count + 50 bytes per triangle.
	if len(data) >= 84 {
		triCount := binary.LittleEndian.Uint32(data[80:84])
		expectedLen := uint64(84) + uint64(triCount)*50
		if expectedLen == uint64(len(data)) {
			return nil
		}
	}
	if bytes.HasPrefix(bytes.ToLower(trimmed), []byte("solid")) {
		return nil
	}
	return errors.New("invalid STL: neither valid binary STL length nor ASCII solid header")
}

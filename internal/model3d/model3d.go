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
	"unicode"
	"unicode/utf8"
)

const (
	MIMEGLB   = "model/gltf-binary"
	MIMEGLTF  = "model/gltf+json"
	MIMESTL   = "model/stl"
	MIMEOBJ   = "model/obj"
	MIMEBlend = "application/x-blender"

	//Why: Mirror the embedded zero-CDN JS viewer's safety caps on the server so
	// viewer_url is never issued for a model the browser parser will refuse to render.
	MaxViewerLines      = 2_000_000
	MaxViewerVertices   = 1_500_000
	MaxViewerTriangles  = 500_000
	MaxViewerNodeDepth  = 64
	MaxViewerNodeVisits = 4096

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

// ValidateSelfContained enforces the zero-external-network, zero-WASM, and
// viewer-cap contract for 3D viewer artifacts:
//   - .glb / .gltf: glTF 2.x only, no external buffer/image URIs (standalone .gltf
//     requires data: URIs on every buffer; GLB allows omitted URI only on buffer[0]),
//     no WASM compression extensions (Draco / Meshopt), and bounded accessors/nodes.
//   - .obj: rejects mtllib directives (including Unicode-whitespace prefixes) and
//     enforces viewer line/vertex/triangle limits.
//   - .stl: requires valid non-empty ASCII or binary STL payload with 1..MaxViewerTriangles.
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
		return validateGLTFJSON(data, false)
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
	return validateGLTFJSON(data[20:20+chunkLen], true)
}

type gltfDocument struct {
	Asset struct {
		Version string `json:"version"`
	} `json:"asset"`
	ExtensionsUsed     []string `json:"extensionsUsed"`
	ExtensionsRequired []string `json:"extensionsRequired"`
	Buffers            []struct {
		URI        string `json:"uri"`
		ByteLength int    `json:"byteLength"`
	} `json:"buffers"`
	BufferViews []struct {
		Buffer     int `json:"buffer"`
		ByteOffset int `json:"byteOffset"`
		ByteLength int `json:"byteLength"`
		ByteStride int `json:"byteStride"`
	} `json:"bufferViews"`
	Images []struct {
		URI string `json:"uri"`
	} `json:"images"`
	Accessors []struct {
		BufferView    *int   `json:"bufferView"`
		ByteOffset    int    `json:"byteOffset"`
		ComponentType int    `json:"componentType"`
		Type          string `json:"type"`
		Count         int    `json:"count"`
	} `json:"accessors"`
	Meshes []struct {
		Primitives []struct {
			Mode       *int           `json:"mode"`
			Indices    *int           `json:"indices"`
			Attributes map[string]int `json:"attributes"`
		} `json:"primitives"`
	} `json:"meshes"`
	Nodes []struct {
		Mesh     *int  `json:"mesh"`
		Children []int `json:"children"`
	} `json:"nodes"`
	Scene  int `json:"scene"`
	Scenes []struct {
		Nodes []int `json:"nodes"`
	} `json:"scenes"`
}

func validateGLTFJSON(raw []byte, isGLB bool) error {
	var doc gltfDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("invalid glTF JSON: %w", err)
	}
	ver := trimECMASpaceString(doc.Asset.Version)
	if !strings.HasPrefix(ver, "2.") {
		return fmt.Errorf("unsupported glTF asset.version %q (only 2.x is supported)", ver)
	}
	for _, extName := range doc.ExtensionsUsed {
		if isUnsupportedWASMExtension(extName) {
			return fmt.Errorf("unsupported WASM compression extension %q", extName)
		}
	}
	for _, extName := range doc.ExtensionsRequired {
		if isUnsupportedWASMExtension(extName) {
			return fmt.Errorf("unsupported WASM compression extension %q", extName)
		}
	}
	for i, buf := range doc.Buffers {
		//Why: Only GLB buffer[0] may omit uri (referencing the embedded BIN chunk);
		// standalone .gltf and secondary GLB buffers require inline data: URIs to match the JS parser.
		allowEmpty := isGLB && i == 0
		if err := validateSelfContainedURI("buffer", i, buf.URI, allowEmpty); err != nil {
			return err
		}
	}
	for i, img := range doc.Images {
		if err := validateSelfContainedURI("image", i, img.URI, true); err != nil {
			return err
		}
	}
	return validateGLTFViewerCaps(&doc)
}

func validateGLTFViewerCaps(doc *gltfDocument) error {
	for i, acc := range doc.Accessors {
		if acc.Count < 0 || acc.Count > MaxViewerVertices {
			return fmt.Errorf("glTF accessor[%d] count %d exceeds viewer limit %d", i, acc.Count, MaxViewerVertices)
		}
	}
	totalTris := 0
	countMeshTris := func(meshIdx int) error {
		if meshIdx < 0 || meshIdx >= len(doc.Meshes) {
			return nil
		}
		for _, prim := range doc.Meshes[meshIdx].Primitives {
			if prim.Mode != nil && *prim.Mode != 4 {
				continue
			}
			posIdx, hasPos := prim.Attributes["POSITION"]
			if !hasPos {
				continue
			}
			posLen, ok, err := gltfAccessorReadableLen(doc, posIdx)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			//Why: Mirror viewer3d_parsers.js emitMesh: vCount = pData.length / 3 and indices
			// accessors without a bufferView fall back to non-indexed vCount, while broken
			// bufferView/bounds references fail just like readAccessor throws in JS.
			vCount := posLen / 3
			elemCount := vCount
			if prim.Indices != nil {
				idxLen, idxOK, idxErr := gltfAccessorReadableLen(doc, *prim.Indices)
				if idxErr != nil {
					return idxErr
				}
				if idxOK {
					elemCount = idxLen
				}
			}
			totalTris += elemCount / 3
			if totalTris > MaxViewerTriangles {
				return fmt.Errorf("glTF exceeds viewer triangle limit %d", MaxViewerTriangles)
			}
		}
		return nil
	}
	totalVisits := 0
	visiting := make(map[int]bool)
	var walk func(nodeIdx, depth int) error
	walk = func(nodeIdx, depth int) error {
		if depth > MaxViewerNodeDepth {
			return fmt.Errorf("glTF node hierarchy exceeds viewer max depth %d", MaxViewerNodeDepth)
		}
		totalVisits++
		if totalVisits > MaxViewerNodeVisits {
			return fmt.Errorf("glTF node traversal exceeds viewer visit limit %d", MaxViewerNodeVisits)
		}
		if visiting[nodeIdx] {
			return errors.New("glTF node hierarchy contains a cycle")
		}
		if nodeIdx < 0 || nodeIdx >= len(doc.Nodes) {
			return nil
		}
		visiting[nodeIdx] = true
		node := doc.Nodes[nodeIdx]
		if node.Mesh != nil {
			if err := countMeshTris(*node.Mesh); err != nil {
				return err
			}
		}
		for _, child := range node.Children {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		delete(visiting, nodeIdx)
		return nil
	}
	if doc.Scene >= 0 && doc.Scene < len(doc.Scenes) && len(doc.Scenes[doc.Scene].Nodes) > 0 {
		for _, n := range doc.Scenes[doc.Scene].Nodes {
			if err := walk(n, 0); err != nil {
				return err
			}
		}
		return nil
	}
	for i := range doc.Meshes {
		if err := countMeshTris(i); err != nil {
			return err
		}
	}
	return nil
}

func isUnsupportedWASMExtension(extName string) bool {
	lower := strings.ToLower(trimECMASpaceString(extName))
	//Why: Zero-WASM sandbox CSP forbids WebAssembly decoders (Draco / Meshopt).
	return strings.Contains(lower, "draco") || strings.Contains(lower, "meshopt")
}

func validateSelfContainedURI(kind string, idx int, rawURI string, allowEmpty bool) error {
	uri := trimECMASpaceString(rawURI)
	if uri == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("glTF %s[%d] missing required embedded data: URI", kind, idx)
	}
	//Why: Only inline data: URIs are self-contained; relative paths and remote URLs
	// would trigger external fetches blocked by the zero-CDN viewer CSP.
	if !hasASCIIPrefixFold(uri, "data:") {
		return fmt.Errorf("glTF %s[%d] references external URI %q", kind, idx, uri)
	}
	return nil
}

func hasASCIIPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func validateOBJ(data []byte) error {
	//Why: Stream lines in-place via bytes.IndexByte + Unicode-aware zero-alloc trimming
	// so newline-heavy OBJs cannot amplify memory and Unicode-whitespace mtllib cannot bypass.
	rem := data
	lineNum := 0
	verts := 0
	normals := 0
	triangles := 0
	for len(rem) > 0 {
		lineNum++
		if lineNum > MaxViewerLines {
			return fmt.Errorf("OBJ exceeds viewer line limit %d", MaxViewerLines)
		}
		var line []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			line = rem[:idx]
			rem = rem[idx+1:]
		} else {
			line = rem
			rem = nil
		}
		trimmed := trimECMASpace(line)
		if len(trimmed) == 0 || trimmed[0] == '#' {
			continue
		}
		tok := firstSpaceToken(trimmed)
		if bytes.EqualFold(tok, []byte("mtllib")) {
			//Why: Reject external material library references to preserve zero-external-fetch invariant.
			return fmt.Errorf("OBJ line %d references external mtllib", lineNum)
		}
		switch {
		case len(tok) == 1 && tok[0] == 'v':
			if countSpaceTokensUpTo(trimmed, 4) >= 4 {
				verts++
				if verts > MaxViewerVertices {
					return fmt.Errorf("OBJ exceeds viewer vertex limit %d", MaxViewerVertices)
				}
			}
		case len(tok) == 2 && tok[0] == 'v' && tok[1] == 'n':
			if countSpaceTokensUpTo(trimmed, 4) >= 4 {
				normals++
				if normals > MaxViewerVertices {
					return fmt.Errorf("OBJ exceeds viewer normal limit %d", MaxViewerVertices)
				}
			}
		case len(tok) == 1 && tok[0] == 'f':
			nTokens := countSpaceTokensUpTo(trimmed, MaxViewerTriangles+4)
			if nTokens >= 4 {
				triangles += nTokens - 3
				if triangles > MaxViewerTriangles {
					return fmt.Errorf("OBJ exceeds viewer triangle limit %d", MaxViewerTriangles)
				}
			}
		}
	}
	return nil
}

func validateSTL(data []byte) error {
	if len(trimECMASpace(data)) == 0 {
		return errors.New("STL payload is empty")
	}
	// Binary STL has an 80-byte header + 4-byte uint32 triangle count + 50 bytes per triangle.
	if len(data) >= 84 {
		triCount := binary.LittleEndian.Uint32(data[80:84])
		expectedLen := uint64(84) + uint64(triCount)*50
		if expectedLen == uint64(len(data)) {
			if triCount == 0 {
				return errors.New("invalid STL: binary STL contains zero triangles")
			}
			if triCount > MaxViewerTriangles {
				return fmt.Errorf("binary STL exceeds viewer triangle limit %d", MaxViewerTriangles)
			}
			return nil
		}
	}
	return validateASCIISTL(data)
}

func validateASCIISTL(data []byte) error {
	//Why: Reject NUL bytes so corrupt binary STLs whose 80-byte header begins with "solid"
	// cannot bypass binary length validation via the ASCII fallback.
	if bytes.IndexByte(data, 0) >= 0 {
		return errors.New("invalid STL: neither valid binary STL length nor ASCII STL")
	}
	rem := data
	lines := 0
	sawSolid := false
	vertexLines := 0
	for len(rem) > 0 {
		lines++
		if lines > MaxViewerLines {
			return fmt.Errorf("ASCII STL exceeds viewer line limit %d", MaxViewerLines)
		}
		var line []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			line = rem[:idx]
			rem = rem[idx+1:]
		} else {
			line = rem
			rem = nil
		}
		trimmed := trimECMASpace(line)
		if len(trimmed) == 0 {
			continue
		}
		tok := firstSpaceToken(trimmed)
		if !sawSolid {
			if !bytes.EqualFold(tok, []byte("solid")) {
				return errors.New("invalid STL: neither valid binary STL length nor ASCII solid header")
			}
			sawSolid = true
			continue
		}
		if bytes.EqualFold(tok, []byte("vertex")) && countSpaceTokensUpTo(trimmed, 4) >= 4 {
			vertexLines++
			if vertexLines/3 > MaxViewerTriangles {
				return fmt.Errorf("ASCII STL exceeds viewer triangle limit %d", MaxViewerTriangles)
			}
		}
	}
	//Why: Require at least one complete triangle (3 vertex lines) to align with the browser
	// viewer parser and prevent issuing broken viewer_url links for empty shells.
	if !sawSolid || vertexLines < 3 {
		return errors.New("invalid STL: ASCII STL contains no triangles")
	}
	return nil
}

func gltfAccessorReadableLen(doc *gltfDocument, idx int) (int, bool, error) {
	if idx < 0 || idx >= len(doc.Accessors) {
		return 0, false, nil
	}
	acc := doc.Accessors[idx]
	if acc.BufferView == nil {
		return 0, false, nil
	}
	bvIdx := *acc.BufferView
	if bvIdx < 0 || bvIdx >= len(doc.BufferViews) {
		return 0, false, fmt.Errorf("glTF accessor[%d] references missing bufferView %d", idx, bvIdx)
	}
	bv := doc.BufferViews[bvIdx]
	if bv.Buffer < 0 || bv.Buffer >= len(doc.Buffers) {
		return 0, false, fmt.Errorf("glTF bufferView[%d] references missing buffer %d", bvIdx, bv.Buffer)
	}
	if bv.ByteOffset < 0 || acc.ByteOffset < 0 || bv.ByteStride < 0 {
		return 0, false, fmt.Errorf("glTF accessor[%d] has negative byte offset or stride", idx)
	}
	var compSize int
	switch acc.ComponentType {
	case 5120, 5121:
		compSize = 1
	case 5122, 5123:
		compSize = 2
	case 5125, 5126:
		compSize = 4
	default:
		return 0, false, nil
	}
	var numComp int
	switch acc.Type {
	case "SCALAR":
		numComp = 1
	case "VEC2":
		numComp = 2
	case "VEC3":
		numComp = 3
	case "VEC4":
		numComp = 4
	default:
		return 0, false, nil
	}
	elemBytes := numComp * compSize
	stride := bv.ByteStride
	if stride == 0 {
		stride = elemBytes
	} else if stride < elemBytes {
		return 0, false, fmt.Errorf("glTF bufferView[%d] byteStride %d smaller than element size %d", bvIdx, stride, elemBytes)
	}
	if acc.Count > 0 {
		reqBytes := int64(acc.Count-1)*int64(stride) + int64(elemBytes)
		if bv.ByteLength > 0 && int64(acc.ByteOffset)+reqBytes > int64(bv.ByteLength) {
			return 0, false, fmt.Errorf("glTF accessor[%d] exceeds bufferView[%d] byteLength", idx, bvIdx)
		}
		bufLen := doc.Buffers[bv.Buffer].ByteLength
		if bufLen > 0 && int64(bv.ByteOffset)+int64(acc.ByteOffset)+reqBytes > int64(bufLen) {
			return 0, false, fmt.Errorf("glTF accessor[%d] exceeds buffer[%d] byteLength", idx, bv.Buffer)
		}
	}
	return acc.Count * numComp, true, nil
}

func trimECMASpaceString(s string) string {
	return strings.TrimFunc(s, isECMASpace)
}

// Why: Match ECMAScript String.prototype.trim() / \s+ (which treats U+FEFF BOM as
// whitespace and does not treat U+0085 NEL as whitespace) with zero heap allocations.
func isECMASpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x00A0, 0xFEFF, 0x2028, 0x2029:
		return true
	default:
		return r > 0x7F && unicode.Is(unicode.Zs, r)
	}
}

func trimECMASpace(b []byte) []byte {
	return bytes.TrimFunc(b, isECMASpace)
}

func firstSpaceToken(trimmed []byte) []byte {
	idx := bytes.IndexFunc(trimmed, isECMASpace)
	if idx < 0 {
		return trimmed
	}
	return trimmed[:idx]
}

func countSpaceTokensUpTo(trimmed []byte, limit int) int {
	count := 0
	rem := trimmed
	for len(rem) > 0 && count < limit {
		r, sz := utf8.DecodeRune(rem)
		if isECMASpace(r) {
			rem = rem[sz:]
			continue
		}
		count++
		for len(rem) > 0 {
			r, sz = utf8.DecodeRune(rem)
			if isECMASpace(r) {
				break
			}
			rem = rem[sz:]
		}
	}
	return count
}

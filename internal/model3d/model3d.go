// Package model3d provides shared Layer 0 3D model MIME classification and
// self-contained validation (zero external network/file dependencies, no WASM
// compression extensions) used by internal/preview and sideload 3D exporters.
package model3d

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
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
//     strict extensionsRequired allowlist (currently empty), no WASM compression
//     extensions (Draco / Meshopt) in extensionsUsed, and bounded buffers/accessors/indices/nodes.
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
		return validateGLTFJSON(data, false, false, nil)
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

func validateOBJ(data []byte) error {
	//Why: Stream lines in-place via bytes.IndexByte + Unicode-aware zero-alloc trimming
	// so newline-heavy OBJs cannot amplify memory and Unicode-whitespace mtllib cannot bypass.
	// Count trailing empty segment after a final '\n' to match viewer3d_parsers.js forEachLine.
	rem := data
	lineNum := 0
	verts := 0
	normals := 0
	triangles := 0
	for hasMore := true; hasMore; {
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
			hasMore = false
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
		if err := accountOBJLine(tok, trimmed, lineNum, &verts, &normals, &triangles); err != nil {
			return err
		}
	}
	//Why: Match viewer3d_parsers.js parseOBJ which throws "OBJ contains no renderable faces"
	// when no valid triangulated faces exist, so viewer_url is never issued for unrenderable OBJs.
	if triangles == 0 {
		return errors.New("OBJ contains no renderable faces")
	}
	return nil
}

func accountOBJLine(tok, trimmed []byte, lineNum int, verts, normals, triangles *int) error {
	switch {
	case len(tok) == 1 && tok[0] == 'v':
		if countSpaceTokensUpTo(trimmed, 4) >= 4 {
			if !hasThreeFiniteCoords(trimmed) {
				return fmt.Errorf("OBJ line %d contains non-finite or invalid vertex coordinate", lineNum)
			}
			*verts++
			if *verts > MaxViewerVertices {
				return fmt.Errorf("OBJ exceeds viewer vertex limit %d", MaxViewerVertices)
			}
		}
	case len(tok) == 2 && tok[0] == 'v' && tok[1] == 'n':
		if countSpaceTokensUpTo(trimmed, 4) >= 4 {
			if !hasThreeFiniteCoords(trimmed) {
				return fmt.Errorf("OBJ line %d contains non-finite or invalid normal coordinate", lineNum)
			}
			*normals++
			if *normals > MaxViewerVertices {
				return fmt.Errorf("OBJ exceeds viewer normal limit %d", MaxViewerVertices)
			}
		}
	case len(tok) == 1 && tok[0] == 'f':
		nTokens := countSpaceTokensUpTo(trimmed, MaxViewerTriangles+4)
		if nTokens >= 4 {
			if !objFaceHasValidRefs(trimmed, *verts) {
				return fmt.Errorf("OBJ line %d references invalid vertex index", lineNum)
			}
			*triangles += nTokens - 3
			if *triangles > MaxViewerTriangles {
				return fmt.Errorf("OBJ exceeds viewer triangle limit %d", MaxViewerTriangles)
			}
		}
	}
	return nil
}

func objFaceHasValidRefs(line []byte, vertCount int) bool {
	if vertCount <= 0 {
		return false
	}
	//Why: Tokenize with the same ECMAScript whitespace predicate (isECMASpace)
	// used by countSpaceTokensUpTo and the JS viewer's line.split(/\s+/) so
	// \f/\v/NBSP/U+FEFF separators never diverge between server and viewer.
	rem := line
	fieldIdx := 0
	for len(rem) > 0 {
		r, sz := utf8.DecodeRune(rem)
		if isECMASpace(r) {
			rem = rem[sz:]
			continue
		}
		tokEnd := 0
		for tokEnd < len(rem) {
			tr, tsz := utf8.DecodeRune(rem[tokEnd:])
			if isECMASpace(tr) {
				break
			}
			tokEnd += tsz
		}
		tok := rem[:tokEnd]
		rem = rem[tokEnd:]
		if fieldIdx > 0 {
			if slash := bytes.IndexByte(tok, '/'); slash >= 0 {
				tok = tok[:slash]
			}
			idx, ok := parseOBJInt(tok)
			if !ok || idx == 0 {
				return false
			}
			if idx > 0 {
				if idx > vertCount {
					return false
				}
			} else if vertCount+idx < 0 {
				return false
			}
		}
		fieldIdx++
	}
	return fieldIdx >= 4
}

func parseOBJInt(b []byte) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	switch b[0] {
	case '-':
		neg = true
		b = b[1:]
	case '+':
		b = b[1:]
	}
	if len(b) == 0 {
		return 0, false
	}
	val := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		if val > (MaxViewerVertices+10)/10 {
			return 0, false
		}
		val = val*10 + int(c-'0')
	}
	if neg {
		return -val, true
	}
	return val, true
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
	//Why: Count trailing empty segment after a final '\n' to match viewer3d_parsers.js forEachLine.
	for hasMore := true; hasMore; {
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
			hasMore = false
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
			if !hasThreeFiniteCoords(trimmed) {
				return fmt.Errorf("ASCII STL line %d contains non-finite or invalid vertex coordinate", lines)
			}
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

func hasThreeFiniteCoords(trimmed []byte) bool {
	rem := trimmed
	fieldIdx := 0
	for len(rem) > 0 && fieldIdx < 4 {
		r, sz := utf8.DecodeRune(rem)
		if isECMASpace(r) {
			rem = rem[sz:]
			continue
		}
		tokEnd := 0
		for tokEnd < len(rem) {
			tr, tsz := utf8.DecodeRune(rem[tokEnd:])
			if isECMASpace(tr) {
				break
			}
			tokEnd += tsz
		}
		tok := rem[:tokEnd]
		rem = rem[tokEnd:]
		if fieldIdx >= 1 {
			v, err := strconv.ParseFloat(string(tok), 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				return false
			}
		}
		fieldIdx++
	}
	return fieldIdx == 4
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

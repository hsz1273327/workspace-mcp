package model3d

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	glbMagic     = 0x46546C67 // "glTF" little-endian
	glbChunkJSON = 0x4E4F534A // "JSON" little-endian
	glbChunkBIN  = 0x004E4942 // "BIN\0" little-endian
	glbHeaderLen = 12
)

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
		BufferView    optionalInt `json:"bufferView"`
		ByteOffset    int         `json:"byteOffset"`
		ComponentType int         `json:"componentType"`
		Type          string      `json:"type"`
		Count         optionalInt `json:"count"`
	} `json:"accessors"`
	Meshes []struct {
		Primitives []struct {
			Mode       optionalInt            `json:"mode"`
			Indices    *int                   `json:"indices"`
			Attributes map[string]optionalInt `json:"attributes"`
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
	//Why: Require exact totalLen == len(data) (using uint64 to stay 32-bit safe) so trailing bytes
	// encoding malformed chunks cannot pass server validation and crash viewer3d_parsers.js.
	if uint64(totalLen) != uint64(len(data)) || totalLen < glbHeaderLen+8 {
		return errors.New("invalid GLB: declared length mismatch")
	}
	chunkLen := binary.LittleEndian.Uint32(data[12:16])
	chunkType := binary.LittleEndian.Uint32(data[16:20])
	if chunkType != glbChunkJSON {
		return errors.New("invalid GLB: first chunk must be JSON")
	}
	jsonEnd := uint64(glbHeaderLen+8) + uint64(chunkLen)
	if jsonEnd > uint64(totalLen) {
		return errors.New("invalid GLB: JSON chunk exceeds container length")
	}
	//Why: Scan subsequent chunks to capture the actual embedded BIN chunk length so
	// buffer[0] bounds checks cannot be bypassed by inflated declared byteLength values.
	var hasBin bool
	var binData []byte
	offset := jsonEnd
	for offset+8 <= uint64(totalLen) {
		cLen := uint64(binary.LittleEndian.Uint32(data[offset : offset+4]))
		cType := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		offset += 8
		if offset+cLen > uint64(totalLen) {
			return errors.New("invalid GLB: chunk exceeds container length")
		}
		if cType == glbChunkBIN && !hasBin {
			hasBin = true
			binData = data[offset : offset+cLen]
		}
		offset += cLen
	}
	if offset != uint64(totalLen) {
		return errors.New("invalid GLB: trailing bytes after chunks")
	}
	return validateGLTFJSON(data[20:jsonEnd], true, hasBin, binData)
}

func validateGLTFJSON(raw []byte, isGLB, hasBin bool, binData []byte) error {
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
		if !isSupportedRequiredGLTFExtension(extName) {
			return fmt.Errorf("unsupported required glTF extension %q", trimECMASpaceString(extName))
		}
	}
	actualBufLens, err := validateGLTFBuffers(&doc, isGLB, hasBin, int64(len(binData)))
	if err != nil {
		return err
	}
	for i, img := range doc.Images {
		if err := validateSelfContainedURI("image", i, img.URI, true); err != nil {
			return err
		}
	}
	return validateGLTFViewerCaps(&doc, actualBufLens, binData)
}

func validateGLTFBuffers(doc *gltfDocument, isGLB, hasBin bool, binLen int64) ([]int64, error) {
	actualBufLens := make([]int64, len(doc.Buffers))
	for i, buf := range doc.Buffers {
		//Why: Only GLB buffer[0] may omit uri (referencing the embedded BIN chunk);
		// standalone .gltf and secondary GLB buffers require inline data: URIs to match the JS parser.
		uri := trimECMASpaceString(buf.URI)
		if uri == "" {
			if !isGLB || i != 0 {
				return nil, fmt.Errorf("glTF buffer[%d] missing required embedded data: URI", i)
			}
			if !hasBin {
				return nil, errors.New("glTF buffer[0] requires GLB BIN chunk or embedded data: URI")
			}
			actualBufLens[i] = binLen
		} else {
			if !hasASCIIPrefixFold(uri, "data:") {
				return nil, fmt.Errorf("glTF buffer[%d] references external URI %q", i, uri)
			}
			decodedLen, err := dataURIDecodedLen(uri)
			if err != nil {
				return nil, fmt.Errorf("glTF buffer[%d]: %w", i, err)
			}
			actualBufLens[i] = decodedLen
		}
		//Why: glTF 2.0 requires positive buffer.byteLength and it must not exceed the actual
		// decoded data: URI or GLB BIN payload length used by the browser viewer's ArrayBuffer.
		if buf.ByteLength <= 0 {
			return nil, fmt.Errorf("glTF buffer[%d] byteLength %d must be positive", i, buf.ByteLength)
		}
		if int64(buf.ByteLength) > actualBufLens[i] {
			return nil, fmt.Errorf("glTF buffer[%d] declared byteLength %d exceeds actual payload length %d", i, buf.ByteLength, actualBufLens[i])
		}
	}
	for i, bv := range doc.BufferViews {
		if bv.Buffer < 0 || bv.Buffer >= len(doc.Buffers) {
			return nil, fmt.Errorf("glTF bufferView[%d] references missing buffer %d", i, bv.Buffer)
		}
		if bv.ByteOffset < 0 || bv.ByteStride < 0 {
			return nil, fmt.Errorf("glTF bufferView[%d] has negative byte offset or stride", i)
		}
		if bv.ByteLength <= 0 {
			return nil, fmt.Errorf("glTF bufferView[%d] byteLength %d must be positive", i, bv.ByteLength)
		}
		//Why: Compare via subtraction so huge crafted byteOffset/byteLength pairs cannot overflow int64.
		if bv.ByteOffset > doc.Buffers[bv.Buffer].ByteLength || bv.ByteLength > doc.Buffers[bv.Buffer].ByteLength-bv.ByteOffset {
			return nil, fmt.Errorf("glTF bufferView[%d] exceeds buffer[%d] byteLength", i, bv.Buffer)
		}
	}
	return actualBufLens, nil
}

func validateGLTFViewerCaps(doc *gltfDocument, actualBufLens []int64, binData []byte) error {
	for i, acc := range doc.Accessors {
		if !acc.Count.Present || acc.Count.IsNull {
			return fmt.Errorf("glTF accessor[%d] missing required integer count", i)
		}
		if acc.Count.Value < 0 || acc.Count.Value > MaxViewerVertices {
			return fmt.Errorf("glTF accessor[%d] count %d exceeds viewer limit %d", i, acc.Count.Value, MaxViewerVertices)
		}
	}
	decodedBufs := make([][]byte, len(doc.Buffers))
	maxIdxCache := make(map[int]uint32)
	totalTris := 0
	countMeshTris := func(meshIdx int) error {
		if meshIdx < 0 || meshIdx >= len(doc.Meshes) {
			return nil
		}
		for _, prim := range doc.Meshes[meshIdx].Primitives {
			if prim.Mode.Present && (prim.Mode.IsNull || prim.Mode.Value != 4) {
				continue
			}
			posAttr, hasPos := prim.Attributes["POSITION"]
			if !hasPos || !posAttr.Present || posAttr.IsNull {
				continue
			}
			posLayout, ok, err := resolveGLTFAccessor(doc, actualBufLens, posAttr.Value)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			posLen := posLayout.count * posLayout.numComp
			var primTris int
			if prim.Indices != nil {
				var idxErr error
				primTris, idxErr = validateGLTFPrimitiveIndices(doc, actualBufLens, binData, decodedBufs, maxIdxCache, *prim.Indices, posLen)
				if idxErr != nil {
					return idxErr
				}
			} else {
				//Why: Mirror viewer3d_parsers.js emitMesh non-indexed loop `for (i = 0; i + 2 < pData.length/3; i += 3)`.
				primTris = (posLen + 2) / 9
			}
			totalTris += primTris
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
	} else {
		for i := range doc.Meshes {
			if err := countMeshTris(i); err != nil {
				return err
			}
		}
	}
	//Why: Match viewer3d_parsers.js which throws "glTF/GLB contains no triangle primitives"
	// when totalTris == 0, so viewer_url is only issued for renderable geometry.
	if totalTris == 0 {
		return errors.New("glTF/GLB contains no triangle primitives")
	}
	return nil
}

type optionalInt struct {
	Present bool
	IsNull  bool
	Value   int
}

func (o *optionalInt) UnmarshalJSON(data []byte) error {
	o.Present = true
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" {
		o.IsNull = true
		return nil
	}
	o.IsNull = false
	var v int
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	o.Value = v
	return nil
}

type gltfAccessorLayout struct {
	bufIdx      int
	startOffset int64
	stride      int
	compType    int
	compSize    int
	numComp     int
	count       int
}

func resolveGLTFAccessor(doc *gltfDocument, actualBufLens []int64, idx int) (gltfAccessorLayout, bool, error) {
	if idx < 0 || idx >= len(doc.Accessors) {
		return gltfAccessorLayout{}, false, nil
	}
	acc := doc.Accessors[idx]
	//Why: Match viewer3d_parsers.js where absent bufferView (undefined) is skipped
	// while explicit JSON null throws "glTF accessor references missing bufferView".
	if !acc.BufferView.Present {
		return gltfAccessorLayout{}, false, nil
	}
	if acc.BufferView.IsNull {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] references null bufferView", idx)
	}
	if !acc.Count.Present || acc.Count.IsNull || acc.Count.Value < 0 || acc.Count.Value > MaxViewerVertices {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] count out of safe bounds", idx)
	}
	bvIdx := acc.BufferView.Value
	if bvIdx < 0 || bvIdx >= len(doc.BufferViews) {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] references missing bufferView %d", idx, bvIdx)
	}
	bv := doc.BufferViews[bvIdx]
	if bv.Buffer < 0 || bv.Buffer >= len(doc.Buffers) {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF bufferView[%d] references missing buffer %d", bvIdx, bv.Buffer)
	}
	if bv.ByteOffset < 0 || acc.ByteOffset < 0 || bv.ByteStride < 0 {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] has negative byte offset or stride", idx)
	}
	if bv.ByteLength <= 0 || doc.Buffers[bv.Buffer].ByteLength <= 0 {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] references non-positive bufferView/buffer byteLength", idx)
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
		return gltfAccessorLayout{}, false, nil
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
		return gltfAccessorLayout{}, false, nil
	}
	elemBytes := numComp * compSize
	stride := bv.ByteStride
	if stride == 0 {
		stride = elemBytes
	} else if stride < elemBytes {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF bufferView[%d] byteStride %d smaller than element size %d", bvIdx, stride, elemBytes)
	}
	if acc.ByteOffset > bv.ByteLength {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] exceeds bufferView[%d] byteLength", idx, bvIdx)
	}
	availBV := int64(bv.ByteLength - acc.ByteOffset)
	count := acc.Count.Value
	var reqBytes int64
	if count > 0 {
		//Why: Guard multiplication before computing reqBytes so huge byteStride values cannot wrap int64.
		if int64(elemBytes) > availBV || (count > 1 && int64(stride) > (availBV-int64(elemBytes))/int64(count-1)) {
			return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] exceeds bufferView[%d] byteLength", idx, bvIdx)
		}
		reqBytes = int64(count-1)*int64(stride) + int64(elemBytes)
	}
	bufLen := int64(doc.Buffers[bv.Buffer].ByteLength)
	if bv.Buffer < len(actualBufLens) && actualBufLens[bv.Buffer] < bufLen {
		bufLen = actualBufLens[bv.Buffer]
	}
	if int64(bv.ByteOffset) > bufLen || int64(acc.ByteOffset) > bufLen-int64(bv.ByteOffset) ||
		reqBytes > bufLen-int64(bv.ByteOffset)-int64(acc.ByteOffset) {
		return gltfAccessorLayout{}, false, fmt.Errorf("glTF accessor[%d] exceeds buffer[%d] byteLength", idx, bv.Buffer)
	}
	return gltfAccessorLayout{
		bufIdx:      bv.Buffer,
		startOffset: int64(bv.ByteOffset) + int64(acc.ByteOffset),
		stride:      stride,
		compType:    acc.ComponentType,
		compSize:    compSize,
		numComp:     numComp,
		count:       count,
	}, true, nil
}

func dataURIDecodedLen(uri string) (int64, error) {
	comma := strings.IndexByte(uri, ',')
	if comma < 0 {
		return 0, errors.New("malformed data: URI (missing comma)")
	}
	meta := strings.ToLower(uri[5:comma])
	payload := uri[comma+1:]
	if strings.Contains(meta, ";base64") {
		//Why: Compute decoded base64 byte length in a single zero-alloc pass matching
		// browser WHATWG atob() (ignores ASCII whitespace, validates alphabet/padding).
		var n, pad int64
		for i := 0; i < len(payload); i++ {
			c := payload[i]
			switch {
			case c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r':
				continue
			case c == '=':
				pad++
				if pad > 2 {
					return 0, errors.New("invalid base64 padding in data: URI")
				}
				n++
			case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/':
				if pad > 0 {
					return 0, errors.New("invalid base64 character after padding in data: URI")
				}
				n++
			default:
				return 0, errors.New("invalid base64 character in data: URI")
			}
		}
		if n == 0 {
			return 0, nil
		}
		if pad > 0 {
			if n%4 != 0 {
				return 0, errors.New("invalid base64 padded length in data: URI")
			}
			return (n/4)*3 - pad, nil
		}
		switch n % 4 {
		case 0:
			return (n / 4) * 3, nil
		case 2:
			return (n/4)*3 + 1, nil
		case 3:
			return (n/4)*3 + 2, nil
		default:
			return 0, errors.New("invalid base64 length in data: URI")
		}
	}
	decoded, err := url.PathUnescape(payload)
	if err != nil || !utf8.ValidString(decoded) {
		return 0, errors.New("invalid percent-encoded data: URI")
	}
	return int64(len(decoded)), nil
}

// supportedRequiredGLTFExtensions is the explicit allowlist of glTF 2.0
// extensionsRequired entries supported by the zero-CDN browser viewer.
// Currently empty: any required extension fails closed.
var supportedRequiredGLTFExtensions = map[string]struct{}{}

func isSupportedRequiredGLTFExtension(extName string) bool {
	trimmed := trimECMASpaceString(extName)
	if trimmed == "" {
		return false
	}
	_, ok := supportedRequiredGLTFExtensions[trimmed]
	return ok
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

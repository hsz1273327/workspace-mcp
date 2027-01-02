package model3d

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

func validateGLTFPrimitiveIndices(doc *gltfDocument, actualBufLens []int64, binData []byte, decodedBufs [][]byte, maxIdxCache map[int]uint32, idxAccIdx, posLen int) (int, error) {
	if idxAccIdx < 0 || idxAccIdx >= len(doc.Accessors) {
		return (posLen + 2) / 9, nil
	}
	acc := doc.Accessors[idxAccIdx]
	if !acc.BufferView.Present {
		return (posLen + 2) / 9, nil
	}
	switch acc.ComponentType {
	case 5121, 5123, 5125:
	default:
		return 0, fmt.Errorf("glTF indices accessor[%d] componentType %d must be unsigned integer (5121/5123/5125)", idxAccIdx, acc.ComponentType)
	}
	if acc.Type != "SCALAR" {
		return 0, fmt.Errorf("glTF indices accessor[%d] type %q must be SCALAR", idxAccIdx, acc.Type)
	}
	layout, ok, err := resolveGLTFAccessor(doc, actualBufLens, idxAccIdx)
	if err != nil {
		return 0, err
	}
	if !ok {
		return (posLen + 2) / 9, nil
	}
	if layout.count > 0 {
		maxIdx, cached := maxIdxCache[idxAccIdx]
		if !cached {
			bufBytes, bufErr := gltfBufferBytes(doc, binData, decodedBufs, layout.bufIdx)
			if bufErr != nil {
				return 0, bufErr
			}
			var scanErr error
			maxIdx, scanErr = scanMaxGLTFIndex(bufBytes, layout)
			if scanErr != nil {
				return 0, fmt.Errorf("glTF indices accessor[%d]: %w", idxAccIdx, scanErr)
			}
			maxIdxCache[idxAccIdx] = maxIdx
		}
		maxVert := posLen / 3
		if maxVert <= 0 || uint64(maxIdx) >= uint64(maxVert) {
			return 0, fmt.Errorf("glTF primitive indices accessor[%d] value %d out of bounds for %d vertices", idxAccIdx, maxIdx, maxVert)
		}
	}
	return layout.count / 3, nil
}

func scanMaxGLTFIndex(buf []byte, layout gltfAccessorLayout) (uint32, error) {
	reqEnd := layout.startOffset + int64(layout.count-1)*int64(layout.stride) + int64(layout.compSize)
	if layout.startOffset < 0 || reqEnd > int64(len(buf)) {
		return 0, errors.New("index accessor exceeds decoded buffer bounds")
	}
	var maxVal uint32
	for i := 0; i < layout.count; i++ {
		off := layout.startOffset + int64(i)*int64(layout.stride)
		var v uint32
		switch layout.compType {
		case 5121:
			v = uint32(buf[off])
		case 5123:
			v = uint32(binary.LittleEndian.Uint16(buf[off : off+2]))
		case 5125:
			v = binary.LittleEndian.Uint32(buf[off : off+4])
		}
		if v > maxVal {
			maxVal = v
		}
	}
	return maxVal, nil
}

func gltfBufferBytes(doc *gltfDocument, binData []byte, decodedBufs [][]byte, bufIdx int) ([]byte, error) {
	if decodedBufs[bufIdx] != nil {
		return decodedBufs[bufIdx], nil
	}
	uri := trimECMASpaceString(doc.Buffers[bufIdx].URI)
	if uri == "" {
		decodedBufs[bufIdx] = binData
		return binData, nil
	}
	decoded, err := decodeDataURI(uri)
	if err != nil {
		return nil, fmt.Errorf("glTF buffer[%d]: %w", bufIdx, err)
	}
	decodedBufs[bufIdx] = decoded
	return decoded, nil
}

func parseDataURIParts(uri string) (isBase64 bool, payload string, err error) {
	comma := strings.IndexByte(uri, ',')
	if len(uri) < 5 || !strings.EqualFold(uri[:5], "data:") || comma < 5 {
		return false, "", errors.New("malformed data: URI (missing data: prefix or comma)")
	}
	meta := strings.ToLower(uri[5:comma])
	return strings.Contains(meta, ";base64"), uri[comma+1:], nil
}

func isATOBWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// inspectBase64ATOB validates a base64 payload under browser WHATWG atob() rules
// in a single zero-alloc pass, returning decoded byte length, stripped ASCII
// length, and whether '=' padding is present.
func inspectBase64ATOB(payload string) (decodedLen int64, cleanLen int, hasPad bool, err error) {
	//Why: Browser WHATWG atob() strips ASCII whitespace (including \f) and accepts
	// both padded and unpadded base64; validating once here keeps length checks
	// zero-alloc and guarantees dataURIDecodedLen and decodeDataURI cannot drift.
	var n, pad int64
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		switch {
		case isATOBWhitespace(c):
			continue
		case c == '=':
			pad++
			if pad > 2 {
				return 0, 0, false, errors.New("invalid base64 padding in data: URI")
			}
			n++
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/':
			if pad > 0 {
				return 0, 0, false, errors.New("invalid base64 character after padding in data: URI")
			}
			n++
		default:
			return 0, 0, false, errors.New("invalid base64 character in data: URI")
		}
	}
	if n == 0 {
		return 0, 0, false, nil
	}
	if pad > 0 {
		if n%4 != 0 {
			return 0, 0, false, errors.New("invalid base64 padded length in data: URI")
		}
		return (n/4)*3 - pad, int(n), true, nil
	}
	switch n % 4 {
	case 0:
		return (n / 4) * 3, int(n), false, nil
	case 2:
		return (n/4)*3 + 1, int(n), false, nil
	case 3:
		return (n/4)*3 + 2, int(n), false, nil
	default:
		return 0, 0, false, errors.New("invalid base64 length in data: URI")
	}
}

func decodeDataURI(uri string) ([]byte, error) {
	isBase64, payload, err := parseDataURIParts(uri)
	if err != nil {
		return nil, err
	}
	if isBase64 {
		_, cleanLen, hasPad, err := inspectBase64ATOB(payload)
		if err != nil {
			return nil, err
		}
		if cleanLen == 0 {
			return nil, nil
		}
		clean := make([]byte, 0, cleanLen)
		for i := 0; i < len(payload); i++ {
			if !isATOBWhitespace(payload[i]) {
				clean = append(clean, payload[i])
			}
		}
		if hasPad {
			return base64.StdEncoding.DecodeString(string(clean))
		}
		return base64.RawStdEncoding.DecodeString(string(clean))
	}
	decoded, err := url.PathUnescape(payload)
	if err != nil || !utf8.ValidString(decoded) {
		return nil, errors.New("invalid percent-encoded data: URI")
	}
	return []byte(decoded), nil
}

func dataURIDecodedLen(uri string) (int64, error) {
	isBase64, payload, err := parseDataURIParts(uri)
	if err != nil {
		return 0, err
	}
	if isBase64 {
		decodedLen, _, _, err := inspectBase64ATOB(payload)
		return decodedLen, err
	}
	decoded, err := url.PathUnescape(payload)
	if err != nil || !utf8.ValidString(decoded) {
		return 0, errors.New("invalid percent-encoded data: URI")
	}
	return int64(len(decoded)), nil
}

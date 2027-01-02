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

func decodeDataURI(uri string) ([]byte, error) {
	comma := strings.IndexByte(uri, ',')
	if comma < 0 {
		return nil, errors.New("malformed data: URI (missing comma)")
	}
	meta := strings.ToLower(uri[5:comma])
	payload := uri[comma+1:]
	if strings.Contains(meta, ";base64") {
		clean := make([]byte, 0, len(payload))
		for i := 0; i < len(payload); i++ {
			c := payload[i]
			if c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' {
				continue
			}
			clean = append(clean, c)
		}
		if len(clean) == 0 {
			return nil, nil
		}
		if clean[len(clean)-1] == '=' {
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

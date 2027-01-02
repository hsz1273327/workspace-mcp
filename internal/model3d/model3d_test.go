package model3d

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func buildTestGLB(jsonBody []byte) []byte {
	padded := append([]byte(nil), jsonBody...)
	for len(padded)%4 != 0 {
		padded = append(padded, ' ')
	}
	total := 12 + 8 + len(padded)
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], glbMagic)
	binary.LittleEndian.PutUint32(buf[4:8], 2)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(total))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(padded)))
	binary.LittleEndian.PutUint32(buf[16:20], glbChunkJSON)
	copy(buf[20:], padded)
	return buf
}

func buildTestGLBWithBin(jsonBody []byte, binLen int) []byte {
	paddedJSON := append([]byte(nil), jsonBody...)
	for len(paddedJSON)%4 != 0 {
		paddedJSON = append(paddedJSON, ' ')
	}
	paddedBinLen := binLen
	for paddedBinLen%4 != 0 {
		paddedBinLen++
	}
	total := 12 + 8 + len(paddedJSON) + 8 + paddedBinLen
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], glbMagic)
	binary.LittleEndian.PutUint32(buf[4:8], 2)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(total))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(paddedJSON)))
	binary.LittleEndian.PutUint32(buf[16:20], glbChunkJSON)
	copy(buf[20:], paddedJSON)
	binOff := 20 + len(paddedJSON)
	binary.LittleEndian.PutUint32(buf[binOff:binOff+4], uint32(paddedBinLen))
	binary.LittleEndian.PutUint32(buf[binOff+4:binOff+8], glbChunkBIN)
	return buf
}

func buildMultiNodeGLB(binLen int, posType string, posCount, nodeCount int, nullIdxBV bool) []byte {
	var nodes []string
	var sceneNodes []string
	for i := 0; i < nodeCount; i++ {
		nodes = append(nodes, `{"mesh":0}`)
		sceneNodes = append(sceneNodes, fmt.Sprintf("%d", i))
	}
	accessors := fmt.Sprintf(`[{"bufferView":0,"componentType":5126,"type":%q,"count":%d}]`, posType, posCount)
	prim := `{"attributes":{"POSITION":0}}`
	if nullIdxBV {
		accessors = fmt.Sprintf(`[{"bufferView":0,"componentType":5126,"type":%q,"count":%d},{"componentType":5123,"type":"SCALAR","count":3}]`, posType, posCount)
		prim = `{"attributes":{"POSITION":0},"indices":1}`
	}
	jsonDoc := fmt.Sprintf(
		`{"asset":{"version":"2.0"},"buffers":[{"byteLength":%d}],"bufferViews":[{"buffer":0,"byteLength":%d}],"accessors":%s,"meshes":[{"primitives":[%s]}],"nodes":[%s],"scene":0,"scenes":[{"nodes":[%s]}]}`,
		binLen, binLen, accessors, prim, strings.Join(nodes, ","), strings.Join(sceneNodes, ","),
	)
	return buildTestGLBWithBin([]byte(jsonDoc), binLen)
}

func zeroDataURI(n int) string {
	return "data:application/octet-stream;base64," + base64.StdEncoding.EncodeToString(make([]byte, n))
}

func buildBinarySTL(triCount uint32) []byte {
	buf := make([]byte, 84+int(triCount)*50)
	binary.LittleEndian.PutUint32(buf[80:84], triCount)
	return buf
}

func TestDetectMIMEAndViewerSupport(t *testing.T) {
	cases := []struct {
		file   string
		mime   string
		ok     bool
		viewer bool
	}{
		{"model.glb", MIMEGLB, true, true},
		{"MODEL.GLTF", MIMEGLTF, true, true},
		{"part.stl", MIMESTL, true, true},
		{"mesh.obj", MIMEOBJ, true, true},
		{"scene.blend", MIMEBlend, true, false},
		{"image.png", "", false, false},
	}
	for _, tc := range cases {
		got, ok := DetectMIME(tc.file)
		if got != tc.mime || ok != tc.ok {
			t.Fatalf("DetectMIME(%q) = (%q, %v), want (%q, %v)", tc.file, got, ok, tc.mime, tc.ok)
		}
		if v := IsViewerSupported(tc.file); v != tc.viewer {
			t.Fatalf("IsViewerSupported(%q) = %v, want %v", tc.file, v, tc.viewer)
		}
	}
}

func TestValidateSelfContained(t *testing.T) {
	validASCIISTL := []byte("solid s\nfacet normal 0 0 1\nouter loop\nvertex 0 0 0\nvertex 1 0 0\nvertex 0 1 0\nendloop\nendfacet\nendsolid s\n")
	corruptSolidBinarySTL := append([]byte("solid fake header"), make([]byte, 80)...)
	uri36 := zeroDataURI(36)

	cases := []struct {
		name    string
		file    string
		data    []byte
		wantErr bool
	}{
		{"glb_valid_bin_buf0", "a.glb", buildTestGLBWithBin([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`), 36), false},
		{"glb_zero_triangles_rejected", "a.glb", buildTestGLBWithBin([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`), 12), true},
		{"glb_missing_bin_chunk", "a.glb", buildTestGLB([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`)), true},
		{"glb_declared_exceeds_bin", "a.glb", buildTestGLBWithBin([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":16}]}`), 12), true},
		{"glb_buf1_missing_uri", "a.glb", buildTestGLBWithBin([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12},{"byteLength":4}]}`), 12), true},
		{"glb_external_uri", "a.glb", buildTestGLB([]byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"mesh.bin","byteLength":4}]}`)), true},
		{"glb_v1", "a.glb", func() []byte {
			b := buildTestGLB([]byte(`{"asset":{"version":"2.0"}}`))
			binary.LittleEndian.PutUint32(b[4:8], 1)
			return b
		}(), true},
		{"gltf_valid_data_uri", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":" DATA:application/octet-stream;BASE64,%s ","byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, strings.TrimPrefix(uri36, "data:application/octet-stream;base64,"))), false},
		{"gltf_valid_percent_data_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%20","byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`), false},
		{"gltf_null_buffer_view_rejected", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":null,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)), true},
		{"gltf_declared_exceeds_base64_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AA==","byteLength":24}]}`), true},
		{"gltf_declared_exceeds_percent_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream,AB","byteLength":3}]}`), true},
		{"gltf_buffer_omitted_bytelength", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AAAA"}]}`), true},
		{"gltf_buffer_zero_bytelength", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AAAA","byteLength":0}]}`), true},
		{"gltf_buffer_negative_bytelength", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AAAA","byteLength":-4}]}`), true},
		{"gltf_bv_omitted_bytelength", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0}]}`, uri36)), true},
		{"gltf_bv_zero_bytelength", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":0}]}`, uri36)), true},
		{"gltf_bv_negative_bytelength", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":-4}]}`, uri36)), true},
		{"gltf_bv_oob_buffer", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":24,"byteLength":16}]}`, uri36)), true},
		{"gltf_missing_buffer_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`), true},
		{"gltf_external_image", "a.gltf", []byte(`{"asset":{"version":"2.0"},"images":[{"uri":"tex.png"}]}`), true},
		{"gltf_draco", "a.gltf", []byte(`{"asset":{"version":"2.0"},"extensionsRequired":["KHR_draco_mesh_compression"]}`), true},
		{"gltf_meshopt", "a.gltf", []byte(`{"asset":{"version":"2.0"},"extensionsUsed":["EXT_meshopt_compression"]}`), true},
		{"gltf_ext_feff_trimmed_rejected", "a.gltf", []byte("{\"asset\":{\"version\":\"2.0\"},\"extensionsRequired\":[\"\ufeffKHR_draco_mesh_compression\"]}"), true},
		{"gltf_v1", "a.gltf", []byte(`{"asset":{"version":"1.0"}}`), true},
		{"gltf_version_feff_trimmed_ok", "a.gltf", []byte(fmt.Sprintf("{\"asset\":{\"version\":\"\ufeff2.0\"},\"buffers\":[{\"uri\":%q,\"byteLength\":36}],\"bufferViews\":[{\"buffer\":0,\"byteLength\":36}],\"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"type\":\"VEC3\",\"count\":3}],\"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0}}]}]}", uri36)), false},
		{"gltf_version_nel_not_trimmed_rejected", "a.gltf", []byte("{\"asset\":{\"version\":\"\u00852.0\"}}"), true},
		{"obj_valid", "a.obj", []byte("# comment\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n"), false},
		{"obj_no_faces_rejected", "a.obj", []byte("# comment\nv 0 0 0\n"), true},
		{"obj_oob_face_index_rejected", "a.obj", []byte("v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 4\n"), true},
		{"obj_mtllib", "a.obj", []byte("  MTLLIB mat.mtl\nv 0 0 0\n"), true},
		{"obj_unicode_nbsp_mtllib", "a.obj", []byte("\u00a0mtllib evil.mtl\nv 0 0 0\n"), true},
		{"obj_unicode_emsp_mtllib", "a.obj", []byte("\u2003mtllib evil.mtl\nv 0 0 0\n"), true},
		{"obj_feff_bom_mtllib", "a.obj", []byte("\ufeffmtllib evil.mtl\nv 0 0 0\n"), true},
		{"gltf_vec4_pos_over_cap", "a.glb", buildMultiNodeGLB(48000, "VEC4", 3000, 376, false), true},
		{"gltf_null_indices_bv_fallback_over_cap", "a.glb", buildMultiNodeGLB(36000, "VEC3", 3000, 501, true), true},
		{"gltf_at_triangle_cap_ok", "a.glb", buildMultiNodeGLB(36000, "VEC3", 3000, 500, false), false},
		{"gltf_missing_buffer_view", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)), true},
		{"gltf_accessor_oob_buffer_view", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":16}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)), true},
		{"gltf_accessor_stride_too_small", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36,"byteStride":4}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)), true},
		{"gltf_accessor_stride_oob", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36,"byteStride":16}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)), true},
		{"gltf_accessor_negative_offset", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"byteOffset":-4,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)), true},
		{"gltf_bv_negative_offset", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":-4,"byteLength":36}]}`, uri36)), true},
		{"gltf_bv_negative_stride", "a.gltf", []byte(fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36,"byteStride":-4}]}`, uri36)), true},
		{"gltf_nel_prefixed_data_uri_rejected", "a.gltf", []byte("{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"uri\":\"\u0085data:application/octet-stream;base64,AA==\",\"byteLength\":1}]}"), true},
		{"gltf_feff_prefixed_data_uri_ok", "a.gltf", []byte(fmt.Sprintf("{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"uri\":\"\ufeff%s\",\"byteLength\":36}],\"bufferViews\":[{\"buffer\":0,\"byteLength\":36}],\"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"type\":\"VEC3\",\"count\":3}],\"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0}}]}]}", uri36)), false},
		{"gltf_oversized_accessor", "a.gltf", []byte(`{"asset":{"version":"2.0"},"accessors":[{"count":1500001}]}`), true},
		{"gltf_node_cycle", "a.gltf", []byte(`{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[0]}],"nodes":[{"children":[0]}]}`), true},
		{"stl_ascii_valid", "a.stl", validASCIISTL, false},
		{"stl_ascii_empty", "a.stl", []byte("solid empty\nendsolid empty\n"), true},
		{"stl_binary_valid", "a.stl", buildBinarySTL(1), false},
		{"stl_binary_zero_tri", "a.stl", buildBinarySTL(0), true},
		{"stl_corrupt_solid_binary", "a.stl", corruptSolidBinarySTL, true},
		{"blend_rejected", "a.blend", []byte("BLENDER-v305"), true},
		{"empty_rejected", "a.obj", nil, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSelfContained(tc.file, tc.data)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateSelfContained(%s): err=%v, wantErr=%v", tc.file, err, tc.wantErr)
			}
		})
	}
}

func TestValidateOBJNewlineHeavyZeroAlloc(t *testing.T) {
	//Why: Guard against memory amplification regressions on newline/token-heavy OBJs.
	payload := append(bytes.Repeat([]byte("v 1 2 3\n\n# c\n"), 20000), []byte("f 1 2 3\n")...)
	if err := ValidateSelfContained("heavy.obj", payload); err != nil {
		t.Fatalf("unexpected error on valid heavy OBJ: %v", err)
	}
	allocs := testing.AllocsPerRun(5, func() {
		if err := validateOBJ(payload); err != nil {
			t.Fatalf("validateOBJ failed: %v", err)
		}
	})
	if allocs > 0 {
		t.Fatalf("validateOBJ allocated %.0f times on newline-heavy OBJ, want 0", allocs)
	}
}

func TestValidateBinarySTLTriangleCapBoundary(t *testing.T) {
	if err := ValidateSelfContained("ok.stl", buildBinarySTL(MaxViewerTriangles)); err != nil {
		t.Fatalf("expected %d triangles to pass, got %v", MaxViewerTriangles, err)
	}
	if err := ValidateSelfContained("too_big.stl", buildBinarySTL(MaxViewerTriangles+1)); err == nil {
		t.Fatalf("expected %d triangles to be rejected", MaxViewerTriangles+1)
	}
}

func TestValidateOBJSingleFaceOverCapAndFEFFSeparators(t *testing.T) {
	// Single face with MaxViewerTriangles+4 tokens yields MaxViewerTriangles+1 fan triangles -> must reject.
	var bigFace bytes.Buffer
	bigFace.WriteString("v 0 0 0\n")
	bigFace.WriteString("f")
	for i := 0; i < MaxViewerTriangles+3; i++ {
		bigFace.WriteString(" 1")
	}
	bigFace.WriteByte('\n')
	if err := ValidateSelfContained("bigface.obj", bigFace.Bytes()); err == nil || !strings.Contains(err.Error(), "triangle limit") {
		t.Fatalf("expected triangle limit error for %d tokens, got %v", MaxViewerTriangles+4, err)
	}

	// U+FEFF-separated tokens in OBJ must be counted toward the triangle cap.
	var feffFace bytes.Buffer
	feffFace.WriteString("v 0 0 0\n")
	feffFace.WriteString("f")
	for i := 0; i < MaxViewerTriangles+3; i++ {
		feffFace.WriteString("\ufeff1")
	}
	feffFace.WriteByte('\n')
	if err := ValidateSelfContained("feff_face.obj", feffFace.Bytes()); err == nil || !strings.Contains(err.Error(), "triangle limit") {
		t.Fatalf("expected triangle limit error for FEFF-separated over-cap OBJ face, got %v", err)
	}

	// Valid OBJ faces using \f, \v, NBSP, and U+FEFF separators must match JS \s+ tokenization.
	for _, payload := range []string{
		"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 1 1 0\nf 1 2 3\f4\n",
		"v 0 0 0\nv 1 0 0\nv 0 1 0\nf\v1\u00a02\ufeff3\n",
	} {
		if err := ValidateSelfContained("ecma_ws.obj", []byte(payload)); err != nil {
			t.Fatalf("expected ECMAScript-whitespace OBJ to pass, got %v", err)
		}
	}
}

func TestDataURIDecodedLenEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		uri     string
		want    int64
		wantErr bool
	}{
		{"missing_comma", "data:application/octet-stream;base64", 0, true},
		{"b64_empty", "data:application/octet-stream;base64,", 0, false},
		{"b64_whitespace_ignored", "data:application/octet-stream;base64, A A\t=\r\n=\f ", 1, false},
		{"b64_pad_1", "data:application/octet-stream;base64,AAA=", 2, false},
		{"b64_pad_2", "data:application/octet-stream;base64,AA==", 1, false},
		{"b64_unpadded_mod0", "data:application/octet-stream;base64,AAAA", 3, false},
		{"b64_unpadded_mod2", "data:application/octet-stream;base64,AA", 1, false},
		{"b64_unpadded_mod3", "data:application/octet-stream;base64,AAA", 2, false},
		{"b64_unpadded_mod1_invalid", "data:application/octet-stream;base64,A", 0, true},
		{"b64_padded_non_mult4_invalid", "data:application/octet-stream;base64,AA=", 0, true},
		{"b64_pad_gt_2_invalid", "data:application/octet-stream;base64,A===", 0, true},
		{"b64_char_after_pad_invalid", "data:application/octet-stream;base64,AA=A", 0, true},
		{"b64_invalid_alphabet", "data:application/octet-stream;base64,AA!A", 0, true},
		{"percent_valid_utf8", "data:text/plain,A%20%E2%9C%93", 5, false},
		{"percent_invalid_escape", "data:text/plain,A%ZZ", 0, true},
		{"percent_invalid_utf8", "data:text/plain,%FF%FE", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dataURIDecodedLen(tc.uri)
			if (err != nil) != tc.wantErr {
				t.Fatalf("dataURIDecodedLen(%q): err=%v, wantErr=%v", tc.uri, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("dataURIDecodedLen(%q) = %d, want %d", tc.uri, got, tc.want)
			}
		})
	}
}

func TestValidateGLBContainerAndTrailingChunkGuards(t *testing.T) {
	valid := buildTestGLB([]byte(`{"asset":{"version":"2.0"}}`))
	// Append 8 trailing bytes encoding an oversized chunk length (matches viewer crash vector).
	withTrailingChunk := append(append([]byte(nil), valid...), 0xFF, 0xFF, 0xFF, 0x7F, 0x42, 0x49, 0x4E, 0x00)

	// Valid header totalLen matching file length, but 4 stray trailing bytes after JSON chunk.
	strayBytes := append(append([]byte(nil), valid...), 0x00, 0x00, 0x00, 0x00)
	binary.LittleEndian.PutUint32(strayBytes[8:12], uint32(len(strayBytes)))

	// Second chunk (BIN) declared length exceeds container totalLen.
	binOverflow := append(append([]byte(nil), valid...), 0xFF, 0x00, 0x00, 0x00, 0x42, 0x49, 0x4E, 0x00)
	binary.LittleEndian.PutUint32(binOverflow[8:12], uint32(len(binOverflow)))

	// First chunk is not JSON.
	badChunkType := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badChunkType[16:20], glbChunkBIN)

	// JSON chunk length exceeds container totalLen.
	jsonOverflow := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(jsonOverflow[12:16], uint32(len(jsonOverflow)+8))

	// Bad magic header.
	badMagic := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badMagic[0:4], 0x12345678)

	// Declared totalLen exceeds actual buffer length (truncated file).
	truncatedTotal := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(truncatedTotal[8:12], uint32(len(truncatedTotal)+16))

	cases := []struct {
		name string
		data []byte
	}{
		{"truncated_header", []byte("glTF\x02\x00\x00\x00")},
		{"bad_magic", badMagic},
		{"truncated_total_len", truncatedTotal},
		{"trailing_oversized_chunk", withTrailingChunk},
		{"stray_trailing_bytes", strayBytes},
		{"bad_first_chunk_type", badChunkType},
		{"json_chunk_overflow", jsonOverflow},
		{"bin_chunk_overflow", binOverflow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSelfContained("bad.glb", tc.data); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateGLTFNonIndexedResidueAndOverflowGuards(t *testing.T) {
	// Residue 8 (VEC4 count=2 => posLen=8 => JS counts 1 tri per prim) on no-scene mesh fallback path.
	buildResidueMeshGLB := func(posType string, posCount, binLen, primCount int) []byte {
		prims := make([]string, primCount)
		for i := range prims {
			prims[i] = `{"attributes":{"POSITION":0}}`
		}
		// No scenes/nodes -> exercises the direct doc.Meshes fallback loop.
		jsonDoc := fmt.Sprintf(
			`{"asset":{"version":"2.0"},"buffers":[{"byteLength":%d}],"bufferViews":[{"buffer":0,"byteLength":%d}],"accessors":[{"bufferView":0,"componentType":5126,"type":%q,"count":%d}],"meshes":[{"primitives":[%s]}]}`,
			binLen, binLen, posType, posCount, strings.Join(prims, ","),
		)
		return buildTestGLBWithBin([]byte(jsonDoc), binLen)
	}

	// Build a compact 500,001-triangle case using 500 nodes x 1001 primitives (or 251 primitives x 1993 nodes):
	// Use 500 nodes referencing 1 mesh with 1001 primitives of VEC4 count=2 (posLen=8 -> 1 tri/prim) = 500,500 tris > 500,000.
	buildResidueSceneGLB := func(posType string, posCount, binLen, primCount, nodeCount int) []byte {
		prims := make([]string, primCount)
		for i := range prims {
			prims[i] = `{"attributes":{"POSITION":0}}`
		}
		nodes := make([]string, nodeCount)
		sceneNodes := make([]string, nodeCount)
		for i := range nodes {
			nodes[i] = `{"mesh":0}`
			sceneNodes[i] = fmt.Sprintf("%d", i)
		}
		jsonDoc := fmt.Sprintf(
			`{"asset":{"version":"2.0"},"buffers":[{"byteLength":%d}],"bufferViews":[{"buffer":0,"byteLength":%d}],"accessors":[{"bufferView":0,"componentType":5126,"type":%q,"count":%d}],"meshes":[{"primitives":[%s]}],"nodes":[%s],"scene":0,"scenes":[{"nodes":[%s]}]}`,
			binLen, binLen, posType, posCount, strings.Join(prims, ","), strings.Join(nodes, ","), strings.Join(sceneNodes, ","),
		)
		return buildTestGLBWithBin([]byte(jsonDoc), binLen)
	}

	// Residue 8 (VEC4 count=2, 32 bytes): 1 tri/prim * 1001 prims * 500 nodes = 500,500 > MaxViewerTriangles -> reject!
	if err := ValidateSelfContained("res8.glb", buildResidueSceneGLB("VEC4", 2, 32, 1001, 500)); err == nil {
		t.Fatalf("expected posLen%%9==8 over-cap GLB to be rejected")
	}
	// Residue 7 (SCALAR count=7, 28 bytes): 1 tri/prim * 1001 prims * 500 nodes = 500,500 > MaxViewerTriangles -> reject!
	if err := ValidateSelfContained("res7.glb", buildResidueSceneGLB("SCALAR", 7, 28, 1001, 500)); err == nil {
		t.Fatalf("expected posLen%%9==7 over-cap GLB to be rejected")
	}
	// Residue 6 (SCALAR count=6, 24 bytes): 0 tris/prim -> rejected as zero-triangle geometry!
	if err := ValidateSelfContained("res6_noscene.glb", buildResidueMeshGLB("SCALAR", 6, 24, 100)); err == nil {
		t.Fatalf("expected posLen%%9==6 zero-triangle GLB to be rejected")
	}

	// Overflow guards: huge byteStride, huge bv.byteOffset, huge acc.byteOffset, count=0 OOB offset.
	uri36 := zeroDataURI(36)
	overflowCases := []struct {
		name string
		json string
	}{
		{"huge_byte_stride", fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36,"byteStride":9223372036854775807}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)},
		{"huge_bv_byte_offset", fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteOffset":9223372036854775800,"byteLength":16}]}`, uri36)},
		{"huge_acc_byte_offset", fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"byteOffset":9223372036854775800,"componentType":5126,"type":"VEC3","count":1}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)},
		{"count_zero_acc_offset_oob", fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"byteOffset":40,"componentType":5126,"type":"VEC3","count":0}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36)},
	}
	for _, tc := range overflowCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSelfContained("overflow.gltf", []byte(tc.json)); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}
}

func buildTestGLBWithBinData(jsonBody, bin []byte) []byte {
	paddedJSON := append([]byte(nil), jsonBody...)
	for len(paddedJSON)%4 != 0 {
		paddedJSON = append(paddedJSON, ' ')
	}
	paddedBin := append([]byte(nil), bin...)
	for len(paddedBin)%4 != 0 {
		paddedBin = append(paddedBin, 0)
	}
	total := 12 + 8 + len(paddedJSON) + 8 + len(paddedBin)
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], glbMagic)
	binary.LittleEndian.PutUint32(buf[4:8], 2)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(total))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(paddedJSON)))
	binary.LittleEndian.PutUint32(buf[16:20], glbChunkJSON)
	copy(buf[20:], paddedJSON)
	binOff := 20 + len(paddedJSON)
	binary.LittleEndian.PutUint32(buf[binOff:binOff+4], uint32(len(paddedBin)))
	binary.LittleEndian.PutUint32(buf[binOff+4:binOff+8], glbChunkBIN)
	copy(buf[binOff+8:], paddedBin)
	return buf
}

func TestValidateGLTFIndicesComponentTypeAndBounds(t *testing.T) {
	makeIndexedGLB := func(posType string, posCount, posBytes, idxCompType int, idxType string, idxCount, idxStride int, idxBytes []byte) []byte {
		bin := make([]byte, posBytes+len(idxBytes))
		copy(bin[posBytes:], idxBytes)
		strideField := ""
		if idxStride > 0 {
			strideField = fmt.Sprintf(`,"byteStride":%d`, idxStride)
		}
		jsonDoc := fmt.Sprintf(
			`{"asset":{"version":"2.0"},"buffers":[{"byteLength":%d}],"bufferViews":[{"buffer":0,"byteOffset":0,"byteLength":%d},{"buffer":0,"byteOffset":%d,"byteLength":%d%s}],"accessors":[{"bufferView":0,"componentType":5126,"type":%q,"count":%d},{"bufferView":1,"componentType":%d,"type":%q,"count":%d}],"meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1}]}]}`,
			len(bin), posBytes, posBytes, len(idxBytes), strideField, posType, posCount, idxCompType, idxType, idxCount,
		)
		return buildTestGLBWithBinData([]byte(jsonDoc), bin)
	}

	u16Bytes := func(vals ...uint16) []byte {
		b := make([]byte, len(vals)*2)
		for i, v := range vals {
			binary.LittleEndian.PutUint16(b[i*2:i*2+2], v)
		}
		return b
	}
	u32Bytes := func(vals ...uint32) []byte {
		b := make([]byte, len(vals)*4)
		for i, v := range vals {
			binary.LittleEndian.PutUint32(b[i*4:i*4+4], v)
		}
		return b
	}
	stridedU16 := make([]byte, 12) // stride 4, 3 indices: 0, 1, 2
	binary.LittleEndian.PutUint16(stridedU16[0:2], 0)
	binary.LittleEndian.PutUint16(stridedU16[4:6], 1)
	binary.LittleEndian.PutUint16(stridedU16[8:10], 2)

	// Standalone .gltf with base64 data URI (whitespace + unpadded) and percent-encoded data URI.
	makeIndexedGLTF := func(idxURI string, idxLen int) []byte {
		posURI := zeroDataURI(36)
		return []byte(fmt.Sprintf(
			`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36},{"uri":%q,"byteLength":%d}],"bufferViews":[{"buffer":0,"byteLength":36},{"buffer":1,"byteLength":%d}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3},{"bufferView":1,"componentType":5121,"type":"SCALAR","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1}]}]}`,
			posURI, idxURI, idxLen, idxLen,
		))
	}
	b64ValidIdx := "data:application/octet-stream;base64, A A E C " // [0, 1, 2] with whitespace, unpadded
	b64OOBIdx := "data:application/octet-stream;base64," + base64.StdEncoding.EncodeToString([]byte{0, 1, 3})
	pctValidIdx := "data:application/octet-stream,%00%01%02"
	pctOOBIdx := "data:application/octet-stream,%00%01%03"
	uri36 := zeroDataURI(36)
	indicesNullFallback := []byte(fmt.Sprintf(
		`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":null}]}]}`,
		uri36,
	))
	indicesOutOfRangeFallback := []byte(fmt.Sprintf(
		`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":99}]}]}`,
		uri36,
	))
	indicesNullBufferView := []byte(fmt.Sprintf(
		`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3},{"bufferView":null,"componentType":5123,"type":"SCALAR","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1}]}]}`,
		uri36,
	))

	cases := []struct {
		name    string
		file    string
		data    []byte
		wantErr bool
	}{
		// Allow cases
		{"u8_in_bounds", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5121, "SCALAR", 3, 0, []byte{0, 1, 2}), false},
		{"u16_in_bounds", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5123, "SCALAR", 3, 0, u16Bytes(0, 1, 2)), false},
		{"u16_strided_in_bounds", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5123, "SCALAR", 3, 4, stridedU16), false},
		{"u32_in_bounds", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5125, "SCALAR", 3, 0, u32Bytes(0, 1, 2)), false},
		{"vec4_floor_in_bounds", "a.glb", makeIndexedGLB("VEC4", 2, 32, 5121, "SCALAR", 3, 0, []byte{0, 1, 1}), false},
		{"gltf_base64_in_bounds", "a.gltf", makeIndexedGLTF(b64ValidIdx, 3), false},
		{"gltf_percent_in_bounds", "a.gltf", makeIndexedGLTF(pctValidIdx, 3), false},
		{"indices_null_fallback_non_indexed", "a.gltf", indicesNullFallback, false},
		{"indices_out_of_range_fallback_non_indexed", "a.gltf", indicesOutOfRangeFallback, false},
		// Deny cases: componentType / type
		{"i8_signed_rejected", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5120, "SCALAR", 3, 0, []byte{0, 1, 2}), true},
		{"i16_signed_rejected", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5122, "SCALAR", 3, 0, u16Bytes(0, 1, 2)), true},
		{"f32_float_rejected", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5126, "SCALAR", 3, 0, u32Bytes(0, 0, 0)), true},
		{"unknown_component_type_rejected", "a.glb", makeIndexedGLB("VEC3", 3, 36, 9999, "SCALAR", 3, 0, u16Bytes(0, 1, 2)), true},
		{"non_scalar_indices_rejected", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5121, "VEC3", 3, 0, make([]byte, 9)), true},
		// Deny cases: out-of-bounds index values
		{"u8_oob", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5121, "SCALAR", 3, 0, []byte{0, 1, 3}), true},
		{"u16_oob", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5123, "SCALAR", 3, 0, u16Bytes(0, 1, 3)), true},
		{"u32_high_bit_oob", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5125, "SCALAR", 3, 0, u32Bytes(0, 1, 0xFFFFFFFF)), true},
		{"trailing_fourth_index_oob", "a.glb", makeIndexedGLB("VEC3", 3, 36, 5121, "SCALAR", 4, 0, []byte{0, 1, 2, 99}), true},
		{"vec4_floor_oob", "a.glb", makeIndexedGLB("VEC4", 2, 32, 5121, "SCALAR", 3, 0, []byte{0, 1, 2}), true},
		{"gltf_base64_oob", "a.gltf", makeIndexedGLTF(b64OOBIdx, 3), true},
		{"gltf_percent_oob", "a.gltf", makeIndexedGLTF(pctOOBIdx, 3), true},
		{"indices_null_buffer_view_rejected", "a.gltf", indicesNullBufferView, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSelfContained(tc.file, tc.data)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateSelfContained(%s): err=%v, wantErr=%v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestValidateGLTFNullMetadataParity(t *testing.T) {
	uri36 := zeroDataURI(36)
	cases := []struct {
		name    string
		json    string
		wantErr bool
	}{
		{
			name:    "mode_omitted_allowed",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: false,
		},
		{
			name:    "mode_4_allowed",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"mode":4,"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: false,
		},
		{
			name:    "mode_null_skipped_yields_no_triangles",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"mode":null,"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: true,
		},
		{
			name:    "mode_null_alongside_valid_prim_allowed",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"mode":null,"attributes":{"POSITION":0}},{"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: false,
		},
		{
			name:    "count_missing_rejected",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3"}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: true,
		},
		{
			name:    "count_null_rejected",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":null}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: true,
		},
		{
			name:    "position_null_not_coerced_to_accessor_0",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":null}}]}]}`, uri36),
			wantErr: true,
		},
		{
			name:    "position_null_alongside_valid_prim_allowed",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":null}},{"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: false,
		},
		{
			name:    "scenes_nodes_null_rejected",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}],"nodes":[{"mesh":0}],"scene":0,"scenes":[{"nodes":[null]}]}`, uri36),
			wantErr: true,
		},
		{
			name:    "nodes_children_null_rejected",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}],"nodes":[{"mesh":0,"children":[null]}],"scene":0,"scenes":[{"nodes":[0]}]}`, uri36),
			wantErr: true,
		},
		{
			name:    "primitives_null_element_rejected",
			json:    fmt.Sprintf(`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[null,{"attributes":{"POSITION":0}}]}]}`, uri36),
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSelfContained("meta.gltf", []byte(tc.json))
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateSelfContained(%s): err=%v, wantErr=%v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestValidateGLTFExtensionsRequiredAllowlist(t *testing.T) {
	uri36 := zeroDataURI(36)
	base := func(extFields string) []byte {
		if extFields != "" {
			extFields = extFields + ","
		}
		return []byte(fmt.Sprintf(
			`{"asset":{"version":"2.0"},%s"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`,
			extFields, uri36,
		))
	}
	cases := []struct {
		name    string
		ext     string
		wantErr bool
	}{
		{"no_extensions_allowed", ``, false},
		{"empty_extensionsRequired_allowed", `"extensionsRequired":[]`, false},
		{"optional_non_wasm_extensionsUsed_allowed", `"extensionsUsed":["KHR_materials_unlit"]`, false},
		{"non_wasm_extensionsRequired_rejected", `"extensionsRequired":["KHR_materials_unlit"]`, true},
		{"draco_extensionsRequired_rejected", `"extensionsRequired":["KHR_draco_mesh_compression"]`, true},
		{"blank_extensionsRequired_rejected", `"extensionsRequired":["   "]`, true},
		{"meshopt_extensionsUsed_rejected", `"extensionsUsed":["EXT_meshopt_compression"]`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSelfContained("ext.gltf", base(tc.ext))
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateSelfContained(%s): err=%v, wantErr=%v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestValidateOBJAndASCIISTLTrailNewlineLineCapParity(t *testing.T) {
	// OBJ: 4 content lines + (MaxViewerLines-4) blank lines = MaxViewerLines total lines without trailing '\n'.
	objPrefix := "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3"
	objPad := bytes.Repeat([]byte("\n"), MaxViewerLines-4)
	objAtCap := make([]byte, 0, len(objPrefix)+len(objPad))
	objAtCap = append(objAtCap, objPrefix...)
	objAtCap = append(objAtCap, objPad...)
	if err := ValidateSelfContained("cap_ok.obj", objAtCap); err != nil {
		t.Fatalf("OBJ at exact MaxViewerLines (%d) without trailing newline failed: %v", MaxViewerLines, err)
	}
	// Appending one trailing '\n' creates MaxViewerLines+1 iterations in JS forEachLine -> must reject.
	objOverCap := append(append([]byte(nil), objAtCap...), '\n')
	if err := ValidateSelfContained("cap_over.obj", objOverCap); err == nil || !strings.Contains(err.Error(), "line limit") {
		t.Fatalf("OBJ with trailing newline exceeding MaxViewerLines: got %v, want line limit error", err)
	}

	// ASCII STL: 9 content lines + (MaxViewerLines-9) blank lines = MaxViewerLines total lines without trailing '\n'.
	stlPrefix := "solid s\nfacet normal 0 0 1\nouter loop\nvertex 0 0 0\nvertex 1 0 0\nvertex 0 1 0\nendloop\nendfacet\nendsolid s"
	stlPad := bytes.Repeat([]byte("\n"), MaxViewerLines-9)
	stlAtCap := make([]byte, 0, len(stlPrefix)+len(stlPad))
	stlAtCap = append(stlAtCap, stlPrefix...)
	stlAtCap = append(stlAtCap, stlPad...)
	if err := ValidateSelfContained("cap_ok.stl", stlAtCap); err != nil {
		t.Fatalf("ASCII STL at exact MaxViewerLines (%d) without trailing newline failed: %v", MaxViewerLines, err)
	}
	stlOverCap := append(append([]byte(nil), stlAtCap...), '\n')
	if err := ValidateSelfContained("cap_over.stl", stlOverCap); err == nil || !strings.Contains(err.Error(), "line limit") {
		t.Fatalf("ASCII STL with trailing newline exceeding MaxViewerLines: got %v, want line limit error", err)
	}
}

func TestValidateGLTFNodeDepthAndVisitCaps(t *testing.T) {
	uri36 := zeroDataURI(36)
	buildChain := func(count int) []byte {
		var nodes strings.Builder
		nodes.WriteByte('[')
		for i := 0; i < count; i++ {
			if i > 0 {
				nodes.WriteByte(',')
			}
			if i+1 < count {
				fmt.Fprintf(&nodes, `{"children":[%d]}`, i+1)
			} else {
				nodes.WriteString(`{"mesh":0}`)
			}
		}
		nodes.WriteByte(']')
		return []byte(fmt.Sprintf(
			`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}],"nodes":%s,"scene":0,"scenes":[{"nodes":[0]}]}`,
			uri36, nodes.String(),
		))
	}
	// Depth starts at 0 for root node -> MaxViewerNodeDepth+1 (65) nodes reach depth 64 (allowed), 66 reach 65 (rejected).
	if err := ValidateSelfContained("depth64.gltf", buildChain(MaxViewerNodeDepth+1)); err != nil {
		t.Fatalf("expected chain of %d nodes (depth %d) to succeed, got %v", MaxViewerNodeDepth+1, MaxViewerNodeDepth, err)
	}
	if err := ValidateSelfContained("depth65.gltf", buildChain(MaxViewerNodeDepth+2)); err == nil {
		t.Fatalf("expected chain of %d nodes (depth %d) to be rejected", MaxViewerNodeDepth+2, MaxViewerNodeDepth+1)
	}

	buildFlat := func(count int) []byte {
		var nodes, roots strings.Builder
		nodes.WriteByte('[')
		roots.WriteByte('[')
		for i := 0; i < count; i++ {
			if i > 0 {
				nodes.WriteByte(',')
				roots.WriteByte(',')
			}
			nodes.WriteString(`{"mesh":0}`)
			fmt.Fprintf(&roots, "%d", i)
		}
		nodes.WriteByte(']')
		roots.WriteByte(']')
		return []byte(fmt.Sprintf(
			`{"asset":{"version":"2.0"},"buffers":[{"uri":%q,"byteLength":36}],"bufferViews":[{"buffer":0,"byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}],"nodes":%s,"scene":0,"scenes":[{"nodes":%s}]}`,
			uri36, nodes.String(), roots.String(),
		))
	}
	if err := ValidateSelfContained("visits4096.gltf", buildFlat(MaxViewerNodeVisits)); err != nil {
		t.Fatalf("expected %d node visits to succeed, got %v", MaxViewerNodeVisits, err)
	}
	if err := ValidateSelfContained("visits4097.gltf", buildFlat(MaxViewerNodeVisits+1)); err == nil {
		t.Fatalf("expected %d node visits to be rejected", MaxViewerNodeVisits+1)
	}
}

func TestValidateOBJNegativeAndZeroVertexIndices(t *testing.T) {
	cases := []struct {
		name    string
		obj     string
		wantErr bool
	}{
		{"negative_in_bounds", "v 0 0 0\nv 1 0 0\nv 0 1 0\nf -3 -2 -1\n", false},
		{"negative_oob", "v 0 0 0\nv 1 0 0\nv 0 1 0\nf -4 -2 -1\n", true},
		{"zero_index_rejected", "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 0 1 2\n", true},
	}
	for _, tc := range cases {
		err := ValidateSelfContained(tc.name+".obj", []byte(tc.obj))
		if (err != nil) != tc.wantErr {
			t.Fatalf("OBJ %s: err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

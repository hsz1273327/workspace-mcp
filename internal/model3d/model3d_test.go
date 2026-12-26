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
		{"glb_valid_bin_buf0", "a.glb", buildTestGLBWithBin([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`), 12), false},
		{"glb_missing_bin_chunk", "a.glb", buildTestGLB([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`)), true},
		{"glb_declared_exceeds_bin", "a.glb", buildTestGLBWithBin([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":16}]}`), 12), true},
		{"glb_buf1_missing_uri", "a.glb", buildTestGLBWithBin([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12},{"byteLength":4}]}`), 12), true},
		{"glb_external_uri", "a.glb", buildTestGLB([]byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"mesh.bin","byteLength":4}]}`)), true},
		{"glb_v1", "a.glb", func() []byte {
			b := buildTestGLB([]byte(`{"asset":{"version":"2.0"}}`))
			binary.LittleEndian.PutUint32(b[4:8], 1)
			return b
		}(), true},
		{"gltf_valid_data_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":" DATA:application/octet-stream;BASE64,AAAA ","byteLength":3}]}`), false},
		{"gltf_valid_percent_data_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream,ABC%20","byteLength":4}]}`), false},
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
		{"gltf_version_feff_trimmed_ok", "a.gltf", []byte("{\"asset\":{\"version\":\"\ufeff2.0\"}}"), false},
		{"gltf_version_nel_not_trimmed_rejected", "a.gltf", []byte("{\"asset\":{\"version\":\"\u00852.0\"}}"), true},
		{"obj_valid", "a.obj", []byte("# comment\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n"), false},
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
		{"gltf_feff_prefixed_data_uri_ok", "a.gltf", []byte("{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"uri\":\"\ufeffdata:application/octet-stream;base64,AA==\",\"byteLength\":1}]}"), false},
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
	payload := bytes.Repeat([]byte("v 1 2 3\n\n# c\n"), 20000)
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
	bigFace.WriteString("f")
	for i := 0; i < MaxViewerTriangles+3; i++ {
		bigFace.WriteString(" 1")
	}
	bigFace.WriteByte('\n')
	if err := ValidateSelfContained("bigface.obj", bigFace.Bytes()); err == nil {
		t.Fatalf("expected single face with %d tokens to exceed triangle cap", MaxViewerTriangles+4)
	}

	// U+FEFF-separated tokens in OBJ must be counted toward the triangle cap.
	var feffFace bytes.Buffer
	feffFace.WriteString("f")
	for i := 0; i < MaxViewerTriangles+3; i++ {
		feffFace.WriteString("\ufeff1")
	}
	feffFace.WriteByte('\n')
	if err := ValidateSelfContained("feff_face.obj", feffFace.Bytes()); err == nil {
		t.Fatalf("expected FEFF-separated over-cap OBJ face to be rejected")
	}
}

package model3d

import (
	"bytes"
	"encoding/binary"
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

	cases := []struct {
		name    string
		file    string
		data    []byte
		wantErr bool
	}{
		{"glb_valid_bin_buf0", "a.glb", buildTestGLB([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`)), false},
		{"glb_buf1_missing_uri", "a.glb", buildTestGLB([]byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12},{"byteLength":4}]}`)), true},
		{"glb_external_uri", "a.glb", buildTestGLB([]byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"mesh.bin"}]}`)), true},
		{"glb_v1", "a.glb", func() []byte {
			b := buildTestGLB([]byte(`{"asset":{"version":"2.0"}}`))
			binary.LittleEndian.PutUint32(b[4:8], 1)
			return b
		}(), true},
		{"gltf_valid_data_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":" DATA:application/octet-stream;BASE64,AAAA "}]}`), false},
		{"gltf_missing_buffer_uri", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"byteLength":12}]}`), true},
		{"gltf_external_image", "a.gltf", []byte(`{"asset":{"version":"2.0"},"images":[{"uri":"tex.png"}]}`), true},
		{"gltf_draco", "a.gltf", []byte(`{"asset":{"version":"2.0"},"extensionsRequired":["KHR_draco_mesh_compression"]}`), true},
		{"gltf_meshopt", "a.gltf", []byte(`{"asset":{"version":"2.0"},"extensionsUsed":["EXT_meshopt_compression"]}`), true},
		{"gltf_v1", "a.gltf", []byte(`{"asset":{"version":"1.0"}}`), true},
		{"obj_valid", "a.obj", []byte("# comment\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n"), false},
		{"obj_mtllib", "a.obj", []byte("  MTLLIB mat.mtl\nv 0 0 0\n"), true},
		{"obj_unicode_nbsp_mtllib", "a.obj", []byte("\u00a0mtllib evil.mtl\nv 0 0 0\n"), true},
		{"obj_unicode_emsp_mtllib", "a.obj", []byte("\u2003mtllib evil.mtl\nv 0 0 0\n"), true},
		{"obj_feff_bom_mtllib", "a.obj", []byte("\ufeffmtllib evil.mtl\nv 0 0 0\n"), true},
		{"gltf_vec4_pos_over_cap", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AA==","byteLength":24000000}],"bufferViews":[{"buffer":0,"byteLength":24000000}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC4","count":1500000}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`), true},
		{"gltf_null_indices_bv_fallback_over_cap", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AA==","byteLength":12000000}],"bufferViews":[{"buffer":0,"byteLength":12000000}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":1000000},{"componentType":5123,"type":"SCALAR","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1},{"attributes":{"POSITION":0},"indices":1}]}]}`), true},
		{"gltf_at_triangle_cap_ok", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AA==","byteLength":18000000}],"bufferViews":[{"buffer":0,"byteLength":18000000}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":1500000}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`), false},
		{"gltf_missing_buffer_view", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AA==","byteLength":36}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`), true},
		{"gltf_accessor_oob_buffer_view", "a.gltf", []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AA==","byteLength":16}],"bufferViews":[{"buffer":0,"byteLength":16}],"accessors":[{"bufferView":0,"componentType":5126,"type":"VEC3","count":3}],"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}`), true},
		{"gltf_nel_prefixed_data_uri_rejected", "a.gltf", []byte("{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"uri\":\"\u0085data:application/octet-stream;base64,AA==\"}]}"), true},
		{"gltf_feff_prefixed_data_uri_ok", "a.gltf", []byte("{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"uri\":\"\ufeffdata:application/octet-stream;base64,AA==\"}]}"), false},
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

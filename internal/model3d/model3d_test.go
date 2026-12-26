package model3d

import (
	"encoding/binary"
	"testing"
)

func makeTestGLB(jsonChunk []byte) []byte {
	pad := (4 - (len(jsonChunk) % 4)) % 4
	padded := append(append([]byte(nil), jsonChunk...), make([]byte, pad)...)
	for i := len(jsonChunk); i < len(padded); i++ {
		padded[i] = 0x20
	}
	total := uint32(12 + 8 + len(padded))
	out := make([]byte, 0, total)
	hdr := make([]byte, 20)
	binary.LittleEndian.PutUint32(hdr[0:4], glbMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], 2)
	binary.LittleEndian.PutUint32(hdr[8:12], total)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(padded)))
	binary.LittleEndian.PutUint32(hdr[16:20], glbChunkJSON)
	out = append(out, hdr...)
	out = append(out, padded...)
	return out
}

func TestDetectMIMEAndViewerSupport(t *testing.T) {
	cases := []struct {
		file    string
		want    string
		ok      bool
		viewObj bool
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
		if got != tc.want || ok != tc.ok {
			t.Errorf("DetectMIME(%q) = (%q, %v), want (%q, %v)", tc.file, got, ok, tc.want, tc.ok)
		}
		if v := IsViewerSupported(tc.file); v != tc.viewObj {
			t.Errorf("IsViewerSupported(%q) = %v, want %v", tc.file, v, tc.viewObj)
		}
	}
}

func TestValidateSelfContained(t *testing.T) {
	validGLTF := []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"data:application/octet-stream;base64,AAAA"}]}`)
	if err := ValidateSelfContained("a.gltf", validGLTF); err != nil {
		t.Fatalf("expected valid glTF to pass, got %v", err)
	}
	if err := ValidateSelfContained("a.glb", makeTestGLB([]byte(`{"asset":{"version":"2.0"}}`))); err != nil {
		t.Fatalf("expected valid GLB to pass, got %v", err)
	}

	// Reject external buffer URI.
	extBuf := []byte(`{"asset":{"version":"2.0"},"buffers":[{"uri":"https://evil.example/buf.bin"}]}`)
	if err := ValidateSelfContained("a.gltf", extBuf); err == nil {
		t.Fatalf("expected external buffer URI to be rejected")
	}

	// Reject relative image URI.
	relImg := []byte(`{"asset":{"version":"2.0"},"images":[{"uri":"textures/albedo.png"}]}`)
	if err := ValidateSelfContained("a.gltf", relImg); err == nil {
		t.Fatalf("expected relative image URI to be rejected")
	}

	// Reject glTF 1.0.
	v1 := []byte(`{"asset":{"version":"1.0"}}`)
	if err := ValidateSelfContained("a.gltf", v1); err == nil {
		t.Fatalf("expected glTF 1.0 to be rejected")
	}

	// Reject Draco & Meshopt WASM extensions.
	draco := []byte(`{"asset":{"version":"2.0"},"extensionsRequired":["KHR_draco_mesh_compression"]}`)
	if err := ValidateSelfContained("a.glb", makeTestGLB(draco)); err == nil {
		t.Fatalf("expected Draco extension to be rejected")
	}
	meshopt := []byte(`{"asset":{"version":"2.0"},"extensionsUsed":["EXT_meshopt_compression"]}`)
	if err := ValidateSelfContained("a.gltf", meshopt); err == nil {
		t.Fatalf("expected Meshopt extension to be rejected")
	}

	// OBJ valid vs mtllib rejected.
	if err := ValidateSelfContained("cube.obj", []byte("v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n")); err != nil {
		t.Fatalf("expected clean OBJ to pass, got %v", err)
	}
	if err := ValidateSelfContained("cube.obj", []byte("mtllib cube.mtl\nv 0 0 0\n")); err == nil {
		t.Fatalf("expected OBJ with mtllib to be rejected")
	}

	// STL ASCII & binary valid vs garbage rejected.
	if err := ValidateSelfContained("part.stl", []byte("solid test\nendsolid test\n")); err != nil {
		t.Fatalf("expected ASCII STL to pass, got %v", err)
	}
	binSTL := make([]byte, 84+50)
	binary.LittleEndian.PutUint32(binSTL[80:84], 1)
	if err := ValidateSelfContained("part.stl", binSTL); err != nil {
		t.Fatalf("expected binary STL to pass, got %v", err)
	}
	if err := ValidateSelfContained("part.stl", []byte("not-an-stl")); err == nil {
		t.Fatalf("expected invalid STL to be rejected")
	}

	// .blend rejected for browser viewer.
	if err := ValidateSelfContained("scene.blend", []byte("BLENDER-v300")); err == nil {
		t.Fatalf("expected .blend to be rejected for viewer")
	}
}

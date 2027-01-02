package model3d

import "testing"

func TestValidateSelfContainedRejectsNonFiniteOBJAndASCIISTL(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		payload  string
	}{
		{
			name:     "obj_nan_vertex",
			filename: "bad.obj",
			payload:  "v NaN 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n",
		},
		{
			name:     "obj_inf_vertex",
			filename: "bad.obj",
			payload:  "v Infinity 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n",
		},
		{
			name:     "obj_nan_normal",
			filename: "bad.obj",
			payload:  "v 0 0 0\nv 1 0 0\nv 0 1 0\nvn 0 NaN 1\nf 1 2 3\n",
		},
		{
			name:     "ascii_stl_nan_vertex",
			filename: "bad.stl",
			payload:  "solid s\nfacet normal 0 0 1\nouter loop\nvertex NaN 0 0\nvertex 1 0 0\nvertex 0 1 0\nendloop\nendfacet\nendsolid s\n",
		},
		{
			name:     "ascii_stl_inf_vertex",
			filename: "bad.stl",
			payload:  "solid s\nfacet normal 0 0 1\nouter loop\nvertex -Inf 0 0\nvertex 1 0 0\nvertex 0 1 0\nendloop\nendfacet\nendsolid s\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSelfContained(tc.filename, []byte(tc.payload)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

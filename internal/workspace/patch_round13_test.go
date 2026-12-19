package workspace

import "testing"

func TestApplyHunksToBytes_ZeroContextInsertions(t *testing.T) {
	cases := []struct {
		name string
		orig string
		hunk diffHunk
		want string
	}{
		{
			name: "top insertion @@ -0,0 +1 @@",
			orig: "a\nb\nc\n",
			hunk: diffHunk{
				oldStart: 0, oldCount: 0, newStart: 1, newCount: 1,
				lines: []diffLine{{kind: diffAdd, text: "x"}},
			},
			want: "x\na\nb\nc\n",
		},
		{
			name: "middle insertion @@ -2,0 +3 @@",
			orig: "a\nb\nc\n",
			hunk: diffHunk{
				oldStart: 2, oldCount: 0, newStart: 3, newCount: 1,
				lines: []diffLine{{kind: diffAdd, text: "x"}},
			},
			want: "a\nb\nx\nc\n",
		},
		{
			name: "EOF insertion @@ -3,0 +4 @@",
			orig: "a\nb\nc\n",
			hunk: diffHunk{
				oldStart: 3, oldCount: 0, newStart: 4, newCount: 1,
				lines: []diffLine{{kind: diffAdd, text: "x"}},
			},
			want: "a\nb\nc\nx\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, added, removed, err := applyHunksToBytes("file.txt", []byte(tc.orig), []diffHunk{tc.hunk}, false)
			if err != nil {
				t.Fatalf("applyHunksToBytes: %v", err)
			}
			if added != 1 || removed != 0 {
				t.Fatalf("expected added=1 removed=0, got added=%d removed=%d", added, removed)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", string(got), tc.want)
			}
		})
	}
}

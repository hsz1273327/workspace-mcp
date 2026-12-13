package security

import "testing"

func TestNormalizeSandboxMode(t *testing.T) {
	cases := []struct {
		in      string
		want    SandboxMode
		wantErr bool
	}{
		{in: "", want: SandboxLandlock},
		{in: "  ", want: SandboxLandlock},
		{in: "landlock", want: SandboxLandlock},
		{in: "LANDLOCK", want: SandboxLandlock},
		{in: "auto", want: SandboxAuto},
		{in: " Auto ", want: SandboxAuto},
		{in: "off", want: SandboxOff},
		{in: "OFF", want: SandboxOff},
		{in: "invalid", wantErr: true},
	}
	for _, tc := range cases {
		got, err := NormalizeSandboxMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeSandboxMode(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeSandboxMode(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeSandboxMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

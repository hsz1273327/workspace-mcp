package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateMountsRejectsNonStringFieldsAndVolumeOpts(t *testing.T) {
	cases := []struct {
		name      string
		cfgJSON   string
		wantError bool
	}{
		{
			name: "non-string array source in mount object",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": [{"type": "bind", "source": ["/etc"], "target": "/mnt/etc"}]
			}`,
			wantError: true,
		},
		{
			name: "non-string number source in mount object",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": [{"type": "bind", "source": 123, "target": "/mnt/etc"}]
			}`,
			wantError: true,
		},
		{
			name: "named volume with volume-opt bind device",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": [{"type": "volume", "source": "myvol", "target": "/mnt/etc", "volume-opt": "o=bind,device=/etc"}]
			}`,
			wantError: true,
		},
		{
			name: "named volume with volume-driver",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": [{"type": "volume", "source": "myvol", "target": "/mnt/data", "volume-driver": "local"}]
			}`,
			wantError: true,
		},
		{
			name: "string mount with volume-opt",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": ["type=volume,source=myvol,target=/mnt/data,volume-opt=o=bind"]
			}`,
			wantError: true,
		},
		{
			name: "valid named volume with boolean readonly",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": [{"type": "volume", "source": "myvol", "target": "/mnt/data", "readonly": true}]
			}`,
			wantError: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			dcDir := filepath.Join(ws, ".devcontainer")
			if err := os.MkdirAll(dcDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(tc.cfgJSON), 0o644); err != nil {
				t.Fatal(err)
			}
			err := ValidateDevContainerConfig(ws)
			if tc.wantError && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantError && err != nil {
				t.Fatalf("expected success for %s, got: %v", tc.name, err)
			}
		})
	}
}

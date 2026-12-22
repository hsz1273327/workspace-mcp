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

func TestValidateMountsRejectsWindowsDriveLetterAndUNCShortSyntax(t *testing.T) {
	cases := []struct {
		name      string
		cfgJSON   string
		wantError bool
	}{
		{
			name: "runArgs -v Windows drive backslash",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "C:\\outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "runArgs compact -vC: Windows drive",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-vC:\\outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "runArgs --volume= Windows drive",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["--volume=C:\\outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "runArgs -v Windows drive forward slash",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "C:/outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "runArgs -v Windows drive-relative path",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "C:outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "runArgs -v Windows UNC path",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "\\\\server\\share:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "mounts short-syntax Windows drive",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": ["C:\\outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "runArgs -v single leading backslash rooted path",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "\\outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "runArgs -v Windows NT device namespace path",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "\\??\\C:\\outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "mounts short-syntax single leading backslash",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"mounts": ["\\outside:/mnt"]
			}`,
			wantError: true,
		},
		{
			name: "workspaceMount single leading slash outside workspace",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"workspaceMount": "source=/outside,target=/workspace,type=bind"
			}`,
			wantError: true,
		},
		{
			name: "workspaceMount single leading backslash",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"workspaceMount": "source=\\outside,target=/workspace,type=bind"
			}`,
			wantError: true,
		},
		{
			name: "valid named volume still allowed",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "go-mod-cache:/go/pkg/mod"]
			}`,
			wantError: false,
		},
		{
			name: "valid single-letter named volume still allowed",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "a:/data"]
			}`,
			wantError: false,
		},
		{
			name: "valid single-letter named volume with ro option still allowed",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "a:/data:ro"]
			}`,
			wantError: false,
		},
		{
			name: "valid single-letter named volume with multi-options still allowed",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "a:/data:rw,z,nocopy"]
			}`,
			wantError: false,
		},
		{
			name: "windows drive bind mount with options still rejected",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "C:/outside:/mnt:ro"]
			}`,
			wantError: true,
		},
		{
			name: "windows backslash drive path with ro suffix still rejected",
			cfgJSON: `{
				"image": "mcr.microsoft.com/devcontainers/base:ubuntu",
				"runArgs": ["-v", "C:\\outside:ro"]
			}`,
			wantError: true,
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

	for _, src := range []string{`\outside`, `/outside`, `\??\C:\outside`, `C:\outside`, `C:outside`, `\\server\share`} {
		if isRelativeMountHostSource(src) {
			t.Fatalf("isRelativeMountHostSource(%q) = true, want false", src)
		}
	}
	if _, err := resolveMountHostPath(`\outside`, t.TempDir()); err == nil {
		t.Fatal("resolveMountHostPath(\\outside) succeeded, want error")
	}
	if _, err := resolveMountHostPath(`\??\C:\outside`, t.TempDir()); err == nil {
		t.Fatal("resolveMountHostPath(\\??\\C:\\outside) succeeded, want error")
	}
}

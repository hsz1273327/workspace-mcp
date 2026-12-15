package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateRepoGitConfig_BlocksExecutableToolSections_R14(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
	}{
		{"difftool cmd", "[difftool \"evil\"]\n\tcmd = touch /tmp/pwn\n"},
		{"difftool path", "[difftool \"evil\"]\n\tpath = /tmp/evil\n"},
		{"mergetool cmd", "[mergetool \"evil\"]\n\tcmd = sh -c id\n"},
		{"man cmd", "[man \"evil\"]\n\tcmd = sh -c id\n"},
		{"browser cmd", "[browser \"evil\"]\n\tcmd = sh -c id\n"},
		{"web browser", "[web]\n\tbrowser = evil\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			gitDir := filepath.Join(repo, ".git")
			if err := os.MkdirAll(gitDir, 0o755); err != nil {
				t.Fatalf("mkdir .git: %v", err)
			}
			if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(tc.cfg), 0o600); err != nil {
				t.Fatalf("write .git/config: %v", err)
			}
			if err := ValidateRepoGitConfig(repo); err == nil {
				t.Fatalf("expected %s to be rejected by ValidateRepoGitConfig", tc.name)
			}
		})
	}
}

package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR11GitConfigLineContinuationBypassBlocked(t *testing.T) {
	cases := []struct {
		name        string
		config      string
		wantBlocked bool
		wantSubstr  string
	}{
		{
			name: "double_backslash_before_filter_section",
			config: "[core]\n" +
				"  filemode = true\\\\\n" +
				"[filter \"evil\"]\n" +
				"  clean = sh -c 'payload'\n",
			wantBlocked: true,
			wantSubstr:  "[filter] clean",
		},
		{
			name: "hash_comment_trailing_backslash_before_filter",
			config: "[core]\n" +
				"# comment\\\n" +
				"[filter \"evil\"]\n" +
				"  clean = sh -c 'payload'\n",
			wantBlocked: true,
			wantSubstr:  "[filter] clean",
		},
		{
			name: "semicolon_comment_trailing_backslash_before_credential",
			config: "[core]\n" +
				"  ; comment\\\n" +
				"[credential]\n" +
				"  helper = !evil\n",
			wantBlocked: true,
			wantSubstr:  "[credential] helper",
		},
		{
			name: "bom_comment_trailing_backslash_before_filter",
			config: "\uFEFF# comment\\\n" +
				"[filter \"evil\"]\n" +
				"  clean = sh -c 'payload'\n",
			wantBlocked: true,
			wantSubstr:  "[filter] clean",
		},
		{
			name: "inline_comment_trailing_backslash_before_filter",
			config: "[core]\n" +
				"  filemode = true # inline comment\\\n" +
				"[filter \"evil\"]\n" +
				"  clean = sh -c 'payload'\n",
			wantBlocked: true,
			wantSubstr:  "[filter] clean",
		},
		{
			name: "section_header_trailing_backslash_before_filter",
			config: "[core]\\\n" +
				"[filter \"evil\"]\n" +
				"  clean = sh -c 'payload'\n",
			wantBlocked: true,
			wantSubstr:  "malformed repository git config",
		},
		{
			name: "legitimate_odd_backslash_continuation_still_blocks_http_sslverify",
			config: "[http]\n" +
				"  sslVerify = \\\n" +
				"  false\n",
			wantBlocked: true,
			wantSubstr:  "[http] sslverify",
		},
		{
			name: "benign_config_with_double_backslash_and_comment_backslash",
			config: "# harmless comment\\\n" +
				"[core]\n" +
				"  filemode = true\\\\\n" +
				"  autocrlf = input # note\\\n" +
				"[remote \"origin\"]\n" +
				"  url = https://github.com/hsz1273327/workspace-mcp.git\n",
			wantBlocked: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			gitDir := filepath.Join(repo, ".git")
			if err := os.MkdirAll(gitDir, 0o755); err != nil {
				t.Fatalf("mkdir .git: %v", err)
			}
			if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(tc.config), 0o600); err != nil {
				t.Fatalf("write .git/config: %v", err)
			}
			err := ValidateRepoGitConfig(repo)
			if tc.wantBlocked {
				if err == nil {
					t.Fatalf("expected ValidateRepoGitConfig to block %s, got nil", tc.name)
				}
				if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("expected error containing %q, got: %v", tc.wantSubstr, err)
				}
			} else if err != nil {
				t.Fatalf("expected benign config to pass, got: %v", err)
			}
		})
	}
}

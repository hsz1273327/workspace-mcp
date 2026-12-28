package task

import "testing"

func TestShellGuardBlocksBackslashNewlineLineContinuation(t *testing.T) {
	blockedCases := []struct {
		name   string
		script string
		want   string
	}{
		{"lf_split_gh", "g\\\nh auth token", "gh"},
		{"crlf_split_gh", "g\\\r\nh auth token", "gh"},
		{"lf_split_tea", "t\\\nea issues list", "tea"},
		{"double_quoted_split_gh", "\"g\\\nh\" auth status", "gh"},
		{"path_split_gh", "/usr/bin/g\\\nh auth token", "gh"},
		{"wrapper_env_continuation", "env FOO=1 \\\n g\\\nh auth token", "gh"},
		{"chained_continuation", "echo ok && \\\n g\\\nh auth token", "gh"},
		{"redir_target_continuation", "cat > /tmp/out \\\n $(g\\\nh auth token)", "gh"},
		{"heredoc_delim_continuation_unquoted", "cat <<E\\\nOF\n$(g\\\nh auth token)\nEOF\n", "gh"},
		{"heredoc_body_subst_continuation", "cat <<EOF\n$\\\n(gh auth token)\nEOF\n", "command-substitution"},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			got, blocked := detectForbiddenShellCLI(tc.script)
			if !blocked {
				t.Fatalf("expected script %q to be blocked as %q, but it was allowed", tc.script, tc.want)
			}
			if got != tc.want {
				t.Fatalf("detectForbiddenShellCLI(%q) = %q, want %q", tc.script, got, tc.want)
			}
		})
	}

	allowedCases := []struct {
		name   string
		script string
	}{
		{"single_quoted_literal", "echo 'g\\\nh' && go test ./..."},
		{"normal_multiline_go", "go \\\n test ./..."},
	}
	for _, tc := range allowedCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, blocked := detectForbiddenShellCLI(tc.script); blocked {
				t.Fatalf("expected safe script %q to be allowed, got blocked (%q)", tc.script, got)
			}
		})
	}
}

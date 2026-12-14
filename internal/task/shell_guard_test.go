package task

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDetectForbiddenShellCLIHeredocs(t *testing.T) {
	allowed := []struct {
		name   string
		script string
	}{
		{
			name: "single-quoted python heredoc with markdown backticks and forge words",
			script: `python3 - <<'EOF'
note = "Use ` + "`1000:1000`" + ` or ` + "`\"updateRemoteUserUID\": true`" + `"
gh = "not a command"
tea = "$(gh auth token)"
EOF
echo done`,
		},
		{
			name: "double-quoted heredoc delimiter suppresses expansion",
			script: `cat <<"EOF"
$(gh auth token)
` + "`tea pr list`" + `
gh issue list
EOF`,
		},
		{
			name: "backslash-quoted heredoc delimiter suppresses expansion",
			script: `cat <<\EOF
$(gh auth token)
EOF`,
		},
		{
			name: "partially-quoted heredoc delimiter suppresses expansion",
			script: `cat <<E'O'F
` + "`gh auth token`" + `
EOF`,
		},
		{
			name:   "tab-stripped quoted heredoc with comment on opening line",
			script: "cat <<-'EOF' # trailing comment\n\t`1000:1000`\n\tgh issue list\n\tEOF\necho ok",
		},
		{
			name: "unquoted heredoc with literal gh/tea lines and safe substitution",
			script: `cat <<EOF
gh is mentioned in plain text
tea is also plain text
escaped \$(gh auth token)
escaped \` + "`tea pr list`" + `
safe $(echo hello)
EOF`,
		},
		{
			name: "multiple quoted heredocs on same line",
			script: `paste <(cat <<'A') <(cat <<'B')
$(gh auth token)
A
` + "`tea pr list`" + `
B
echo done`,
		},
		{
			name:   "here-string with literal single-quoted forge CLI",
			script: `cat <<< 'gh issue list'`,
		},
		{
			name: "dollar-prefixed quoted heredoc delimiter preserves literal dollar",
			script: `cat <<$'EOF'
EOF
$(gh auth token)
$EOF
echo ok`,
		},
	}

	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			if fb, blocked := detectForbiddenShellCLI(tc.script); blocked {
				t.Fatalf("expected script to be allowed, got blocked=%q", fb)
			}
		})
	}

	blocked := []struct {
		name   string
		script string
		want   string
	}{
		{
			name: "command after quoted heredoc is still checked",
			script: `cat <<'EOF'
` + "`safe`" + `
EOF
gh issue list`,
			want: "gh",
		},
		{
			name: "unquoted heredoc with $(gh ...)",
			script: `cat <<EOF
hello $(gh auth token)
EOF`,
			want: "gh",
		},
		{
			name:   "unquoted heredoc with backtick tea",
			script: "cat <<EOF\nhello `tea pr list`\nEOF",
			want:   "tea",
		},
		{
			name:   "unquoted tab-stripped heredoc with multiline command substitution",
			script: "cat <<-EOF\n\t$(echo ok\n\tgh issue list)\n\tEOF",
			want:   "gh",
		},
		{
			name: "multiple heredocs where second unquoted heredoc invokes tea",
			script: `cat <<'FIRST' <<SECOND
$(gh auth token)
FIRST
$(tea issues)
SECOND`,
			want: "tea",
		},
		{
			name:   "here-string with $(gh ...)",
			script: `cat <<< "$(gh auth token)"`,
			want:   "gh",
		},
		{
			name:   "here-string with backtick tea",
			script: "cat <<< \"`tea pr list`\"",
			want:   "tea",
		},
	}

	for _, tc := range blocked {
		t.Run("block/"+tc.name, func(t *testing.T) {
			fb, isBlocked := detectForbiddenShellCLI(tc.script)
			if !isBlocked {
				t.Fatalf("expected script to be blocked with %q, but it was allowed", tc.want)
			}
			if fb != tc.want {
				t.Fatalf("expected blocked reason %q, got %q", tc.want, fb)
			}
		})
	}
}

func TestFormatForbiddenShellCLIError(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	// Direct forge CLI error mentions run_control_cli.
	_, err := mgr.RunBash(context.Background(), proj, proj, `gh issue list`, 2*time.Second)
	if err == nil {
		t.Fatal("expected gh invocation to be blocked")
	}
	if !strings.Contains(err.Error(), `direct invocation of "gh" is not allowed in run_bash`) || !strings.Contains(err.Error(), "run_control_cli") {
		t.Fatalf("unexpected gh block error: %v", err)
	}

	// Command-substitution in command position produces a clear, non-misleading error.
	_, err = mgr.RunBash(context.Background(), proj, proj, `$(printf gh) issue list`, 2*time.Second)
	if err == nil {
		t.Fatal("expected command-substitution command name to be blocked")
	}
	if strings.Contains(err.Error(), `direct invocation of "command-substitution"`) {
		t.Fatalf("misleading error message for command-substitution: %v", err)
	}
	if !strings.Contains(err.Error(), "dynamic command name via command substitution") || !strings.Contains(err.Error(), "run_bash") {
		t.Fatalf("unexpected command-substitution error: %v", err)
	}

	// StartBG formats the same distinction with tool name "start_bg".
	_, err = mgr.StartBG(proj, proj, "`echo tea` pr list", 2*time.Second)
	if err == nil {
		t.Fatal("expected StartBG command-substitution command name to be blocked")
	}
	if strings.Contains(err.Error(), `direct invocation of "command-substitution"`) {
		t.Fatalf("misleading StartBG error message for command-substitution: %v", err)
	}
	if !strings.Contains(err.Error(), "dynamic command name via command substitution") || !strings.Contains(err.Error(), "start_bg") {
		t.Fatalf("unexpected StartBG command-substitution error: %v", err)
	}
}

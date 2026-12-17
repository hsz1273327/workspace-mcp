package task

import "testing"

func TestRound11_IsGitCommitCommandSkipsOptionValues(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{name: "plain help", args: []string{"commit", "--help"}, want: false},
		{name: "plain dry-run", args: []string{"commit", "--dry-run"}, want: false},
		{name: "short help", args: []string{"commit", "-h"}, want: false},
		{name: "message value looks like help", args: []string{"commit", "--allow-empty", "-m", "--help"}, want: true},
		{name: "message value looks like dry-run", args: []string{"commit", "-m", "--dry-run"}, want: true},
		{name: "file value looks like help", args: []string{"commit", "-F", "--help"}, want: true},
		{name: "message equals help", args: []string{"commit", "--message=--help"}, want: true},
		{name: "help after double dash", args: []string{"commit", "--", "--help"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := isGitCommitCommand(tc.args)
			if got != tc.want {
				t.Fatalf("isGitCommitCommand(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func TestRound11_ValidateCLIFilePathFlags(t *testing.T) {
	blocked := []struct {
		cli  string
		args []string
	}{
		{cli: "git", args: []string{"commit", "-F", "/etc/passwd"}},
		{cli: "git", args: []string{"commit", "--file=../secret.txt"}},
		{cli: "gh", args: []string{"issue", "create", "--body-file", "/etc/passwd"}},
		{cli: "gh", args: []string{"api", "-F", "file=@/etc/passwd"}},
		{cli: "gh", args: []string{"release", "create", "v1.0", "/etc/passwd"}},
		{cli: "gh", args: []string{"repo", "clone", "owner/repo", "/tmp/out"}},
		{cli: "tea", args: []string{"issues", "create", "--body-file", "~/.ssh/id_rsa"}},
	}
	for _, tc := range blocked {
		if err := validateCLIFilePathFlags(tc.cli, tc.args); err == nil {
			t.Errorf("expected validateCLIFilePathFlags(%q, %v) to fail", tc.cli, tc.args)
		}
	}

	allowed := []struct {
		cli  string
		args []string
	}{
		{cli: "git", args: []string{"commit", "-F", "docs/msg.txt"}},
		{cli: "gh", args: []string{"issue", "create", "--body-file", "-"}},
		{cli: "gh", args: []string{"api", "-F", "title=hello"}},
		{cli: "gh", args: []string{"release", "create", "v1.0", "dist/app.tar.gz"}},
		{cli: "tea", args: []string{"issues", "create", "--title", "hi"}},
	}
	for _, tc := range allowed {
		if err := validateCLIFilePathFlags(tc.cli, tc.args); err != nil {
			t.Errorf("expected validateCLIFilePathFlags(%q, %v) to succeed, got: %v", tc.cli, tc.args, err)
		}
	}
}

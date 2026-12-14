package task

import "testing"

func TestShellGuardBlocksNestedInterpretersAndWrappers(t *testing.T) {
	blockedCases := []struct {
		name   string
		script string
		want   string
	}{
		{"bash_c_gh", "bash -c 'gh pr list'", "gh"},
		{"sh_ec_tea", `/bin/sh -ec "tea issues list"`, "tea"},
		{"zsh_c_nested_gh", `zsh -c 'bash -c "gh auth token"'`, "gh"},
		{"eval_gh", "eval gh auth status", "gh"},
		{"eval_quoted_tea", `eval "tea" issues list`, "tea"},
		{"xargs_gh", "echo 123 | xargs -I{} gh pr view {}", "gh"},
		{"timeout_gh", "timeout 5 gh auth status", "gh"},
		{"timeout_flag_tea", "timeout -s KILL 5s tea pr list", "tea"},
		{"nice_gh", "nice -n 10 gh pr list", "gh"},
	}
	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			got, blocked := detectForbiddenShellCLI(tc.script)
			if !blocked {
				t.Fatalf("expected %q to be blocked as %q, but it was allowed", tc.script, tc.want)
			}
			if got != tc.want {
				t.Fatalf("detectForbiddenShellCLI(%q) = %q, want %q", tc.script, got, tc.want)
			}
		})
	}

	allowedCases := []string{
		"bash -c 'go test ./...'",
		"timeout 30 go test ./...",
		"echo a | xargs -0 ls",
		`eval "echo hello"`,
		"nice -n 5 go build ./...",
	}
	for _, script := range allowedCases {
		if got, blocked := detectForbiddenShellCLI(script); blocked {
			t.Fatalf("expected safe script %q to be allowed, got blocked (%q)", script, got)
		}
	}
}

func TestCloneRepoNormalizesUppercaseHostname(t *testing.T) {
	cases := []CloneRepoOptions{
		{URL: "https://GitHub.com/Org/Repo.git"},
		{URL: "git@GitHub.com:Org/Repo.git"},
		{Host: "GitHub.com", Owner: "Org", Repo: "Repo"},
	}
	for _, opts := range cases {
		proj, err := ResolveCloneProjectID(opts)
		if err != nil {
			t.Fatalf("ResolveCloneProjectID(%+v): %v", opts, err)
		}
		if proj != "github.com/Org/Repo" {
			t.Errorf("ResolveCloneProjectID(%+v) = %q, want %q", opts, proj, "github.com/Org/Repo")
		}
	}
}

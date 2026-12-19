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

package subagent

import (
	"strings"
	"testing"
)

func TestParseReviewVerdict_FencesTemplateAndConflicts(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{
			name: "skips_echoed_template_line",
			text: "- **Verdict**: `APPROVE`, `REQUEST_CHANGES`, or `COMMENT`\n\n**Verdict**: `REQUEST_CHANGES`\n",
			want: "REQUEST_CHANGES",
		},
		{
			name: "ignores_fenced_code_block",
			text: "Findings:\n```go\n**Verdict**: `APPROVE`\n```\n\n**Verdict**: `REQUEST_CHANGES`\n",
			want: "REQUEST_CHANGES",
		},
		{
			name: "conflicting_verdicts_fail_closed",
			text: "**Verdict**: `APPROVE`\n**Verdict**: `REQUEST_CHANGES`\n",
			want: "INCOMPLETE",
		},
		{
			name: "bottom_placed_verdict_works",
			text: "Reviewed all files carefully.\n\n- **Verdict**: `COMMENT`\n",
			want: "COMMENT",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseReviewVerdict(tc.text); got != tc.want {
				t.Fatalf("ParseReviewVerdict() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateReviewPaths_BoundsAndBackslashParity(t *testing.T) {
	tooMany := make([]string, maxReviewExcludePaths+1)
	for i := range tooMany {
		tooMany[i] = "internal/a.go"
	}
	if _, err := ValidateReviewPaths(tooMany); err == nil {
		t.Fatal("expected error when paths exceed maxReviewExcludePaths")
	}
	if _, err := ValidateReviewPaths([]string{strings.Repeat("a", maxReviewExcludePathLen+1)}); err == nil {
		t.Fatal("expected error when path exceeds maxReviewExcludePathLen")
	}
	if _, err := ValidateReviewPaths([]string{`internal\subagent`}); err == nil {
		t.Fatal("expected error for backslash path")
	}
}

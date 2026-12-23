package task

import "testing"

func TestSummaryHasWritePolicyFailure(t *testing.T) {
	cases := []struct {
		name    string
		summary string
		want    bool
	}{
		{
			name:    "enforcement_failed_footer",
			summary: "Final Output:\ndone\n\n=== WRITE POLICY ENFORCEMENT FAILED ===\npolicy_violation: true\nenforcement_error: snapshot overflow\n",
			want:    true,
		},
		{
			name:    "incomplete_rollback_footer",
			summary: "Session ID: abc\n\n=== POLICY VIOLATION (INCOMPLETE ROLLBACK) ===\npolicy_violation: true\nviolated_paths: a.go\n",
			want:    true,
		},
		{
			name:    "rolled_back_footer",
			summary: "Final Output:\nok\n=== POLICY VIOLATION (ROLLED BACK) ===\npolicy_violation: true\nviolated_paths: a.go\n",
			want:    true,
		},
		{
			name:    "inline_prose_quote_no_newline",
			summary: "Final Output:\nMentioned === WRITE POLICY ENFORCEMENT FAILED === inline",
			want:    false,
		},
		{
			name:    "clean_summary",
			summary: "Final Output:\nVerdict: APPROVE\n",
			want:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := summaryHasWritePolicyFailure(tc.summary); got != tc.want {
				t.Fatalf("summaryHasWritePolicyFailure() = %v, want %v", got, tc.want)
			}
		})
	}
}

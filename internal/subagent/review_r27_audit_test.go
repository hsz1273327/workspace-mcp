package subagent

import "testing"

func TestValidateReviewPaths_RejectsGitMetadataSegments_R27(t *testing.T) {
	for _, bad := range []string{
		".git",
		".git/config",
		".GIT/HEAD",
		".git./config",
		"nested/.git/hooks",
	} {
		if _, err := ValidateReviewPaths([]string{bad}); err == nil {
			t.Fatalf("expected ValidateReviewPaths to reject %q", bad)
		}
	}
	got, err := ValidateReviewPaths([]string{"internal/subagent", "README.md"})
	if err != nil || len(got) != 2 {
		t.Fatalf("expected valid review paths to pass, got=%v err=%v", got, err)
	}
}

package config

import (
	"strings"
	"testing"
)

func TestValidateGitCommitPolicyDesignDocMaxBytes(t *testing.T) {
	neg := int64(-1)
	zero := int64(0)
	pos := int64(25600)

	t.Run("accepts zero and positive values", func(t *testing.T) {
		for _, v := range []*int64{nil, &zero, &pos} {
			gcp := GitCommitPolicyConfig{
				Enabled:           true,
				DesignDocMaxBytes: v,
			}
			if err := validateGitCommitPolicyConfig(gcp); err != nil {
				t.Fatalf("unexpected error for design_doc_max_bytes=%v: %v", v, err)
			}
		}
	})

	t.Run("rejects negative global design_doc_max_bytes", func(t *testing.T) {
		gcp := GitCommitPolicyConfig{
			Enabled:           true,
			DesignDocMaxBytes: &neg,
		}
		err := validateGitCommitPolicyConfig(gcp)
		if err == nil || !strings.Contains(err.Error(), "design_doc_max_bytes must be >= 0") {
			t.Fatalf("expected negative design_doc_max_bytes error, got %v", err)
		}
	})

	t.Run("rejects negative per-project design_doc_max_bytes", func(t *testing.T) {
		gcp := GitCommitPolicyConfig{
			Enabled: true,
			Projects: map[string]GitCommitProjectPolicy{
				"github.com/org/repo": {DesignDocMaxBytes: &neg},
			},
		}
		err := validateGitCommitPolicyConfig(gcp)
		if err == nil || !strings.Contains(err.Error(), "design_doc_max_bytes must be >= 0") {
			t.Fatalf("expected negative per-project design_doc_max_bytes error, got %v", err)
		}
	})
}

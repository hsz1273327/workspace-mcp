package security

import (
	"strings"
	"testing"
)

func TestRBACSubagentSwitchesAndSingleWriter(t *testing.T) {
	if !IsReadOnlyTool(ToolReviewCode) || IsWriteTool(ToolReviewCode) {
		t.Fatalf("review_code must be classified as read-only")
	}
	if IsReadOnlyTool(ToolDispatchSubagent) || !IsWriteTool(ToolDispatchSubagent) {
		t.Fatalf("dispatch_subagent must be classified as write-capable")
	}

	// Developer defaults: both review_code and dispatch_subagent are default-deny.
	auth, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev": {Role: RoleDeveloper},
		"rev": {Role: RoleReviewer, AllowSubagentReview: true},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer failed: %v", err)
	}
	if auth.AllowTool("dev", ToolReviewCode) {
		t.Errorf("developer should not have review_code without allow_subagent_review=true")
	}
	if auth.AllowTool("dev", ToolDispatchSubagent) {
		t.Errorf("developer should not have dispatch_subagent without allow_subagent_dispatch=true")
	}
	if !auth.AllowTool("rev", ToolReviewCode) {
		t.Errorf("reviewer with allow_subagent_review=true should be allowed review_code")
	}
	if auth.AllowTool("rev", ToolDispatchSubagent) {
		t.Errorf("reviewer must not be allowed dispatch_subagent")
	}

	// Developer with both switches + denied_tools override.
	auth2, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev": {
			Role:                  RoleDeveloper,
			AllowSubagentReview:   true,
			AllowSubagentDispatch: true,
			DeniedTools:           []string{ToolDispatchSubagent},
		},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(2) failed: %v", err)
	}
	if !auth2.AllowTool("dev", ToolReviewCode) {
		t.Errorf("expected review_code allowed on dev")
	}
	if auth2.AllowTool("dev", ToolDispatchSubagent) {
		t.Errorf("expected denied_tools to override allow_subagent_dispatch")
	}

	// Reviewer with allow_subagent_dispatch=true must fail closed at startup.
	if _, err := NewClientAuthorizer(map[string]ClientPolicy{
		"rev": {Role: RoleReviewer, AllowSubagentDispatch: true},
	}); err == nil || !strings.Contains(err.Error(), "allow_subagent_dispatch") {
		t.Fatalf("expected reviewer + allow_subagent_dispatch error, got %v", err)
	}

	// Second client granted dispatch_subagent counts as a second writer -> rejected.
	if _, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev": {Role: RoleDeveloper},
		"c2":  {AllowedTools: []string{"read_file"}, AllowSubagentDispatch: true},
	}); err == nil || !strings.Contains(err.Error(), "at most one write-capable client") {
		t.Fatalf("expected single-writer violation, got %v", err)
	}
}

func TestRBACAllowedToolsCannotBypassSubagentSwitches(t *testing.T) {
	auth, err := NewClientAuthorizer(map[string]ClientPolicy{
		"custom-ro": {
			AllowedTools: []string{ToolReviewCode, "read_file"},
		},
		"custom-rw": {
			AllowedTools: []string{ToolDispatchSubagent, "read_file"},
		},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer failed: %v", err)
	}
	if auth.AllowTool("custom-ro", ToolReviewCode) {
		t.Fatalf("allowed_tools must not bypass allow_subagent_review=false")
	}
	if auth.AllowTool("custom-rw", ToolDispatchSubagent) {
		t.Fatalf("allowed_tools must not bypass allow_subagent_dispatch=false")
	}

	authWithFlags, err := NewClientAuthorizer(map[string]ClientPolicy{
		"custom-rw": {
			AllowedTools:          []string{ToolReviewCode, ToolDispatchSubagent, "read_file"},
			AllowSubagentReview:   true,
			AllowSubagentDispatch: true,
		},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer with flags failed: %v", err)
	}
	if !authWithFlags.AllowTool("custom-rw", ToolReviewCode) {
		t.Fatalf("expected review_code allowed when both allowed_tools and allow_subagent_review are set")
	}
	if !authWithFlags.AllowTool("custom-rw", ToolDispatchSubagent) {
		t.Fatalf("expected dispatch_subagent allowed when both allowed_tools and allow_subagent_dispatch are set")
	}
}

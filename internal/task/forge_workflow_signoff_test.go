package task

import (
	"context"
	"strings"
	"testing"
)

func TestSignoffCheckpointRenderGateAndEvidence(t *testing.T) {
	req := ForgeWorkflowRequest{
		Title:      "Import normalized UI icons",
		Background: "Add final runtime UI icons after preview comparison",
		Scope:      "Import runtime icons and sync manifest",
		Checkpoints: []WorkflowCheckpointInput{
			{Kind: "research", Text: "Confirm icon IDs, sizes, and licensing"},
			{Kind: "dev", Text: "Normalize and import final runtime icons"},
			{Kind: "signoff", Text: "Owner approves side-by-side preview gallery"},
		},
	}
	body, err := RenderIssueBody("", "", req)
	if err != nil {
		t.Fatalf("RenderIssueBody with signoff failed: %v", err)
	}
	if !strings.Contains(body, "- [ ] [signoff] Owner approves side-by-side preview gallery") {
		t.Fatalf("expected rendered signoff checkpoint, got:\n%s", body)
	}

	gateUnchecked := EvaluateWorkflowGateWithVerifier(288, body, true, nil)
	if gateUnchecked.Passed || gateUnchecked.TotalItems != 3 || gateUnchecked.CompletedItems != 0 {
		t.Fatalf("expected unchecked signoff gate to fail with 3 items, got %+v", gateUnchecked)
	}

	// Direct Forge UI ticks on research/dev/signoff pass strict mode without hand-typed evidence tags.
	checkedBody := strings.ReplaceAll(body, "- [ ] [", "- [x] [")
	gateChecked := EvaluateWorkflowGateWithVerifier(288, checkedBody, true, nil)
	if !gateChecked.Passed || gateChecked.CompletedItems != 3 {
		t.Fatalf("expected checked research/dev/signoff gate to pass under strict mode, got %+v", gateChecked)
	}

	// Agent-driven check_item still requires traceable note/evidence_id and updates the issue body end-to-end.
	repoDir := t.TempDir()
	mgr := &Manager{}
	if _, _, err := mgr.verifyCheckpointEvidence(context.Background(), "github.com/acme/demo", repoDir, repoDir, "signoff", "", "", EvidenceSourceControlPlane); err == nil {
		t.Fatal("expected verifyCheckpointEvidence to reject signoff without note or evidence_id")
	}
	ev, src, err := mgr.verifyCheckpointEvidence(context.Background(), "github.com/acme/demo", repoDir, repoDir, "signoff", "", "Owner approved preview gallery", EvidenceSourceControlPlane)
	if err != nil {
		t.Fatalf("verifyCheckpointEvidence(signoff) failed: %v", err)
	}
	if ev != "Owner approved preview gallery" || src != EvidenceSourceControlPlane {
		t.Fatalf("unexpected signoff evidence=%q source=%q", ev, src)
	}

	updatedBody, state, err := ApplyCheckpointUpdate(body, 3, "", ev)
	if err != nil {
		t.Fatalf("ApplyCheckpointUpdate(signoff) failed: %v", err)
	}
	if !state.Checked || state.Kind != "signoff" || state.Evidence != ev {
		t.Fatalf("unexpected updated signoff state: %+v", state)
	}
	if !strings.Contains(updatedBody, "- [x] [signoff] Owner approves side-by-side preview gallery (evidence: Owner approved preview gallery)") {
		t.Fatalf("expected signoff evidence line in updated body, got:\n%s", updatedBody)
	}
}

package workflow

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifyBranch(t *testing.T) {
	tests := []struct {
		branch string
		want   BranchPhase
	}{
		{branch: "design/v0.6.0-kickoff", want: PhaseDesign},
		{branch: "feature/branch-guidance", want: PhaseFeature},
		{branch: "fix/null-deref", want: PhaseFix},
		{branch: "review/v0.6.0", want: PhaseReview},
		{branch: "doc/update-readme", want: PhaseDoc},
		{branch: "assets/hero-sprites", want: PhaseAssets},
		{branch: "  feature/trimmed  ", want: PhaseFeature},
		{branch: "master", want: PhaseUnknown},
		{branch: "main", want: PhaseUnknown},
		{branch: "chore/misc", want: PhaseUnknown},
		{branch: "feature/", want: PhaseUnknown},
		{branch: "design/", want: PhaseUnknown},
		{branch: "fix/", want: PhaseUnknown},
		{branch: "review/", want: PhaseUnknown},
		{branch: "doc/", want: PhaseUnknown},
		{branch: "assets/", want: PhaseUnknown},
		{branch: "FEATURE/upper", want: PhaseUnknown},
		{branch: "", want: PhaseUnknown},
	}
	for _, tc := range tests {
		if got := ClassifyBranch(tc.branch); got != tc.want {
			t.Errorf("ClassifyBranch(%q) = %q, want %q", tc.branch, got, tc.want)
		}
	}
}

func TestClassifyBranchRef(t *testing.T) {
	tests := []struct {
		ref  string
		want BranchPhase
	}{
		{ref: "design/v0.6.0-kickoff", want: PhaseDesign},
		{ref: "refs/heads/design/v0.6.0-kickoff", want: PhaseDesign},
		{ref: "origin/design/v0.6.0-kickoff", want: PhaseDesign},
		{ref: "refs/remotes/origin/design/v0.6.0-kickoff", want: PhaseDesign},
		{ref: "origin/feature/foo", want: PhaseFeature},
		{ref: "refs/heads/fix/bar", want: PhaseFix},
		{ref: "refs/remotes/origin/review/v0.6.0", want: PhaseReview},
		{ref: "refs/tags/design/v0.6.0", want: PhaseUnknown},
		{ref: "HEAD", want: PhaseUnknown},
		{ref: "master", want: PhaseUnknown},
		{ref: "origin/master", want: PhaseUnknown},
		{ref: "a1b2c3d4e5f6", want: PhaseUnknown},
		{ref: "refs/heads/design/", want: PhaseUnknown},
		{ref: "origin/design/", want: PhaseUnknown},
		{ref: "", want: PhaseUnknown},
	}
	for _, tc := range tests {
		if got := ClassifyBranchRef(tc.ref); got != tc.want {
			t.Errorf("ClassifyBranchRef(%q) = %q, want %q", tc.ref, got, tc.want)
		}
	}
}

func TestDiscoverDesignDocs_FilteringCapAndSymlinks(t *testing.T) {
	tmp := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.md")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	designDir := filepath.Join(tmp, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	for i := 12; i >= 1; i-- {
		name := fmt.Sprintf("spec-%02d.md", i)
		if err := os.WriteFile(filepath.Join(designDir, name), []byte("content"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(designDir, "notes.txt"), []byte("txt"), 0o600); err != nil {
		t.Fatalf("write notes.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, ".hidden.md"), []byte("hidden"), 0o600); err != nil {
		t.Fatalf("write .hidden.md: %v", err)
	}
	if err := os.Mkdir(filepath.Join(designDir, "subdir.md"), 0o755); err != nil {
		t.Fatalf("mkdir subdir.md: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(designDir, "00-symlink.md")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "00-bad\nline.md"), []byte("bad"), 0o600); err != nil {
		t.Fatalf("write control-char filename: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, strings.Repeat("a", MaxDesignDocNameLen)+".md"), []byte("long"), 0o600); err != nil {
		t.Fatalf("write oversized filename: %v", err)
	}

	docs, total := DiscoverDesignDocs(tmp)
	if total != 12 {
		t.Fatalf("total = %d, want 12 (docs=%v)", total, docs)
	}
	if len(docs) != MaxDesignDocs {
		t.Fatalf("len(docs) = %d, want %d (docs=%v)", len(docs), MaxDesignDocs, docs)
	}
	for i := 0; i < MaxDesignDocs; i++ {
		want := fmt.Sprintf("spec-%02d.md", i+1)
		if docs[i] != want {
			t.Errorf("docs[%d] = %q, want %q", i, docs[i], want)
		}
	}
}

func TestDiscoverDesignDocs_LargeDirectoryDeterministicTopK(t *testing.T) {
	tmp := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "000-outside.md")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	designDir := filepath.Join(tmp, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}

	const totalMD = 270
	for i := totalMD; i >= 1; i-- {
		name := fmt.Sprintf("doc-%03d.md", i)
		if err := os.WriteFile(filepath.Join(designDir, name), []byte("ok"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	for i := 0; i < 20; i++ {
		if err := os.WriteFile(filepath.Join(designDir, fmt.Sprintf("extra-%02d.txt", i)), []byte("txt"), 0o600); err != nil {
			t.Fatalf("write extra txt: %v", err)
		}
	}
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(designDir, fmt.Sprintf(".hidden-%02d.md", i)), []byte("h"), 0o600); err != nil {
			t.Fatalf("write hidden md: %v", err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(designDir, fmt.Sprintf("000-link-%02d.md", i))); err != nil {
			t.Fatalf("symlink: %v", err)
		}
	}

	docs, total := DiscoverDesignDocs(tmp)
	if total != totalMD {
		t.Fatalf("total = %d, want %d", total, totalMD)
	}
	if len(docs) != MaxDesignDocs {
		t.Fatalf("len(docs) = %d, want %d", len(docs), MaxDesignDocs)
	}
	for i := 0; i < MaxDesignDocs; i++ {
		want := fmt.Sprintf("doc-%03d.md", i+1)
		if docs[i] != want {
			t.Errorf("docs[%d] = %q, want %q", i, docs[i], want)
		}
	}
}

func TestDiscoverDesignDocs_RejectsSymlinkedDirsAndMissing(t *testing.T) {
	emptyRepo := t.TempDir()
	if docs, total := DiscoverDesignDocs(emptyRepo); len(docs) != 0 || total != 0 {
		t.Fatalf("expected empty for missing docs/design, got docs=%v total=%d", docs, total)
	}
	if docs, total := DiscoverDesignDocs(""); len(docs) != 0 || total != 0 {
		t.Fatalf("expected empty for blank repoRoot, got docs=%v total=%d", docs, total)
	}

	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "escaped.md"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir docs: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "docs", "design")); err != nil {
		t.Fatalf("symlink docs/design: %v", err)
	}
	if docs, total := DiscoverDesignDocs(repo); len(docs) != 0 || total != 0 {
		t.Fatalf("expected symlinked docs/design to be ignored, got docs=%v total=%d", docs, total)
	}

	repo2 := t.TempDir()
	outsideDocs := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outsideDocs, "design"), 0o755); err != nil {
		t.Fatalf("mkdir outside design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDocs, "design", "escaped.md"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("write outside escaped.md: %v", err)
	}
	if err := os.Symlink(outsideDocs, filepath.Join(repo2, "docs")); err != nil {
		t.Fatalf("symlink docs: %v", err)
	}
	if docs, total := DiscoverDesignDocs(repo2); len(docs) != 0 || total != 0 {
		t.Fatalf("expected symlinked docs dir to be ignored, got docs=%v total=%d", docs, total)
	}

	// In-root symlinked docs/design pointing to another directory inside repoRoot.
	repo3 := t.TempDir()
	inRootTarget := filepath.Join(repo3, "private")
	if err := os.MkdirAll(inRootTarget, 0o755); err != nil {
		t.Fatalf("mkdir private: %v", err)
	}
	if err := os.WriteFile(filepath.Join(inRootTarget, "00-secret.md"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("write private md: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repo3, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir docs: %v", err)
	}
	if err := os.Symlink(inRootTarget, filepath.Join(repo3, "docs", "design")); err != nil {
		t.Fatalf("symlink in-root docs/design: %v", err)
	}
	if docs, total := DiscoverDesignDocs(repo3); len(docs) != 0 || total != 0 {
		t.Fatalf("expected in-root symlinked docs/design to be ignored, got docs=%v total=%d", docs, total)
	}

	// Relative in-root symlink for docs -> alt.
	repo4 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo4, "alt", "design"), 0o755); err != nil {
		t.Fatalf("mkdir alt/design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo4, "alt", "design", "00-alt.md"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("write alt md: %v", err)
	}
	if err := os.Symlink("alt", filepath.Join(repo4, "docs")); err != nil {
		t.Fatalf("symlink relative docs: %v", err)
	}
	if docs, total := DiscoverDesignDocs(repo4); len(docs) != 0 || total != 0 {
		t.Fatalf("expected relative in-root symlinked docs to be ignored, got docs=%v total=%d", docs, total)
	}
}

func TestBuildBranchGuidanceWithTemplates(t *testing.T) {
	repo := t.TempDir()
	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0-plan.md"), []byte("secret-body-never-read"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}

	tpl := map[BranchPhase]string{
		PhaseDesign:  "design-rule.",
		PhaseFeature: "feature-rule.",
		PhaseFix:     "fix-rule.",
		PhaseReview:  "review-rule.",
		PhaseDoc:     "doc-rule.",
		PhaseAssets:  "assets-rule.",
	}
	for _, tc := range []struct {
		branch   string
		wantRule string
		wantDocs bool
	}{
		{"design/v0.6.0", "design-rule.", true},
		{"feature/x", "feature-rule.", true},
		{"fix/y", "fix-rule.", true},
		{"review/v0.6.0", "review-rule.", true},
		{"doc/readme", "doc-rule.", false},
		{"assets/ui", "assets-rule.", false},
	} {
		got := BuildBranchGuidanceWithTemplates(tc.branch, repo, tpl)
		if !strings.Contains(got, tc.wantRule) {
			t.Errorf("BuildBranchGuidanceWithTemplates(%q) = %q, want %q", tc.branch, got, tc.wantRule)
		}
		hasDocs := strings.Contains(got, "v0.6.0-plan.md")
		if hasDocs != tc.wantDocs {
			t.Errorf("BuildBranchGuidanceWithTemplates(%q) hasDocs=%v, want %v (got=%q)", tc.branch, hasDocs, tc.wantDocs, got)
		}
		if strings.Contains(got, "secret-body-never-read") {
			t.Errorf("BuildBranchGuidanceWithTemplates(%q) leaked file contents", tc.branch)
		}
	}
	if got := BuildBranchGuidanceWithTemplates("master", repo, tpl); got != "" {
		t.Errorf("expected empty guidance for master, got %q", got)
	}
}

func TestBuildBranchGuidance_DefaultDiscoveryOnly(t *testing.T) {
	repo := t.TempDir()
	if got := BuildBranchGuidance("review/demo", repo); got != ReviewBranchSwitchGuidance {
		t.Errorf("got %q, want %q", got, ReviewBranchSwitchGuidance)
	}
	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("body"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}
	wantReview := ReviewBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if got := BuildBranchGuidance("review/demo", repo); got != wantReview {
		t.Errorf("got %q, want %q", got, wantReview)
	}
	if got := BuildBranchGuidance("doc/readme", repo); got != DocBranchSwitchGuidance {
		t.Errorf("got %q, want %q", got, DocBranchSwitchGuidance)
	}
	if got := BuildBranchGuidance("master", repo); got != "" {
		t.Errorf("expected empty guidance for unmanaged branch, got %q", got)
	}
}

func TestBuildBranchGuidanceForAction_DesignDualCopy(t *testing.T) {
	repo := t.TempDir()
	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("body"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}

	wantCreate := DesignBranchCreateGuidance + " " + DesignConfirmationPolicy + " " + DesignBranchSwitchGuidance + " Design docs: v0.6.0.md."
	gotCreate := BuildBranchGuidanceForAction("design/v0.6.0-kickoff", ActionBranchCreate, repo)
	if gotCreate != wantCreate {
		t.Fatalf("design/ branch_create guidance mismatch:\ngot:  %q\nwant: %q", gotCreate, wantCreate)
	}

	gotSwitch := BuildBranchGuidanceForAction("design/v0.6.0-kickoff", ActionBranchSwitch, repo)
	if !strings.Contains(gotSwitch, DesignBranchSwitchGuidance) || !strings.Contains(gotSwitch, "Design docs: v0.6.0.md.") {
		t.Fatalf("design/ switch guidance mismatch: %q", gotSwitch)
	}
	if strings.Contains(gotSwitch, DesignBranchCreateGuidance) {
		t.Fatalf("design/ switch unexpectedly contained create guidance: %q", gotSwitch)
	}

	// Unknown action must fail closed.
	if gotUnknown := BuildBranchGuidanceForAction("design/v0.6.0-kickoff", BranchAction("merge"), repo); gotUnknown != "" {
		t.Fatalf("expected empty guidance for unknown action, got %q", gotUnknown)
	}

	// review/ surfaces its registered branch_create init + switch rules templates plus design docs.
	wantReviewCreate := ReviewBranchCreateGuidance + " " + ReviewBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if gotReview := BuildBranchGuidanceForAction("review/demo", ActionBranchCreate, repo); gotReview != wantReviewCreate {
		t.Fatalf("review/ branch_create got %q, want %q", gotReview, wantReviewCreate)
	}
}

func TestBuildBranchGuidanceForAction_FeatureDualCopy(t *testing.T) {
	repo := t.TempDir()
	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("body"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}

	wantCreate := FeatureBranchCreateGuidance + " " + ConfirmationPolicyOwnerCheck + " " + FeatureBranchSwitchGuidance + " Design docs: v0.6.0.md."
	gotCreate := BuildBranchGuidanceForAction("feature/v0.6.0-demo", ActionBranchCreate, repo)
	if gotCreate != wantCreate {
		t.Fatalf("feature/ branch_create guidance mismatch:\ngot:  %q\nwant: %q", gotCreate, wantCreate)
	}

	gotSwitch := BuildBranchGuidanceForAction("feature/v0.6.0-demo", ActionBranchSwitch, repo)
	if !strings.Contains(gotSwitch, FeatureBranchSwitchGuidance) || !strings.Contains(gotSwitch, "Design docs: v0.6.0.md.") {
		t.Fatalf("feature/ switch guidance mismatch: %q", gotSwitch)
	}
	if strings.Contains(gotSwitch, FeatureBranchCreateGuidance) {
		t.Fatalf("feature/ switch unexpectedly contained create guidance: %q", gotSwitch)
	}

	if gotUnknown := BuildBranchGuidanceForAction("feature/v0.6.0-demo", BranchAction("merge"), repo); gotUnknown != "" {
		t.Fatalf("expected empty guidance for unknown action, got %q", gotUnknown)
	}
}

func TestBuildBranchGuidanceForAction_FixDualCopy(t *testing.T) {
	repo := t.TempDir()

	// Without design docs, fix/ branch_create composes OnCreate + OnSwitch cleanly while switch emits OnSwitch only.
	wantCreateNoDocs := FixBranchCreateGuidance + " " + ConfirmationPolicyOwnerCheck + " " + FixBranchSwitchGuidance
	if got := BuildBranchGuidanceForAction("fix/v0.6.0-demo", ActionBranchCreate, repo); got != wantCreateNoDocs {
		t.Fatalf("fix/ branch_create without design docs = %q, want %q", got, wantCreateNoDocs)
	}
	if got := BuildBranchGuidanceForAction("fix/v0.6.0-demo", ActionBranchSwitch, repo); got != FixBranchSwitchGuidance {
		t.Fatalf("fix/ switch without design docs = %q, want %q", got, FixBranchSwitchGuidance)
	}

	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("body"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}

	wantCreate := FixBranchCreateGuidance + " " + ConfirmationPolicyOwnerCheck + " " + FixBranchSwitchGuidance + " Design docs: v0.6.0.md."
	gotCreate := BuildBranchGuidanceForAction("fix/v0.6.0-demo", ActionBranchCreate, repo)
	if gotCreate != wantCreate {
		t.Fatalf("fix/ branch_create guidance mismatch:\ngot:  %q\nwant: %q", gotCreate, wantCreate)
	}

	gotSwitch := BuildBranchGuidanceForAction("fix/v0.6.0-demo", ActionBranchSwitch, repo)
	if !strings.Contains(gotSwitch, FixBranchSwitchGuidance) || !strings.Contains(gotSwitch, "Design docs: v0.6.0.md.") {
		t.Fatalf("fix/ switch guidance mismatch: %q", gotSwitch)
	}
	if strings.Contains(gotSwitch, FixBranchCreateGuidance) {
		t.Fatalf("fix/ switch unexpectedly contained create guidance: %q", gotSwitch)
	}

	if gotUnknown := BuildBranchGuidanceForAction("fix/v0.6.0-demo", BranchAction("merge"), repo); gotUnknown != "" {
		t.Fatalf("expected empty guidance for unknown action, got %q", gotUnknown)
	}
}

func TestBuildArchReviewGuidance(t *testing.T) {
	if got := BuildArchReviewGuidance(PhaseDesign); got != ArchReviewGuidanceDesign {
		t.Fatalf("BuildArchReviewGuidance(PhaseDesign) = %q, want %q", got, ArchReviewGuidanceDesign)
	}
	if got := BuildArchReviewGuidance(PhaseFeature); got != ArchReviewGuidanceGeneral {
		t.Fatalf("BuildArchReviewGuidance(PhaseFeature) = %q, want %q", got, ArchReviewGuidanceGeneral)
	}
	if got := BuildArchReviewGuidance(PhaseUnknown); got != ArchReviewGuidanceGeneral {
		t.Fatalf("BuildArchReviewGuidance(PhaseUnknown) = %q, want %q", got, ArchReviewGuidanceGeneral)
	}
}

func TestBuildBranchGuidanceForAction_ReviewDualCopy(t *testing.T) {
	repo := t.TempDir()

	// Without design docs, review/ branch_create composes OnCreate + OnSwitch cleanly while switch emits OnSwitch only.
	wantCreateNoDocs := ReviewBranchCreateGuidance + " " + ReviewBranchSwitchGuidance
	if got := BuildBranchGuidanceForAction("review/v0.6.0-close", ActionBranchCreate, repo); got != wantCreateNoDocs {
		t.Fatalf("review/ branch_create without design docs = %q, want %q", got, wantCreateNoDocs)
	}
	if got := BuildBranchGuidanceForAction("review/v0.6.0-close", ActionBranchSwitch, repo); got != ReviewBranchSwitchGuidance {
		t.Fatalf("review/ switch without design docs = %q, want %q", got, ReviewBranchSwitchGuidance)
	}

	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("body"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}

	wantCreate := ReviewBranchCreateGuidance + " " + ReviewBranchSwitchGuidance + " Design docs: v0.6.0.md."
	gotCreate := BuildBranchGuidanceForAction("review/v0.6.0-close", ActionBranchCreate, repo)
	if gotCreate != wantCreate {
		t.Fatalf("review/ branch_create guidance mismatch:\ngot:  %q\nwant: %q", gotCreate, wantCreate)
	}

	gotSwitch := BuildBranchGuidanceForAction("review/v0.6.0-close", ActionBranchSwitch, repo)
	if !strings.Contains(gotSwitch, ReviewBranchSwitchGuidance) || !strings.Contains(gotSwitch, "Design docs: v0.6.0.md.") {
		t.Fatalf("review/ switch guidance mismatch: %q", gotSwitch)
	}
	if strings.Contains(gotSwitch, ReviewBranchCreateGuidance) {
		t.Fatalf("review/ switch unexpectedly contained create guidance: %q", gotSwitch)
	}

	if gotUnknown := BuildBranchGuidanceForAction("review/v0.6.0-close", BranchAction("merge"), repo); gotUnknown != "" {
		t.Fatalf("expected empty guidance for unknown action, got %q", gotUnknown)
	}
}

func TestBuildBranchGuidanceForAction_AssetsDualCopy(t *testing.T) {
	repo := t.TempDir()
	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("body"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}

	wantCreate := AssetsBranchCreateGuidance + " " + ConfirmationPolicyOwnerCheck + " " + AssetsBranchSwitchGuidance
	gotCreate := BuildBranchGuidanceForAction("assets/card-portraits", ActionBranchCreate, repo)
	if gotCreate != wantCreate {
		t.Fatalf("assets/ branch_create = %q, want %q", gotCreate, wantCreate)
	}
	gotSwitch := BuildBranchGuidanceForAction("assets/card-portraits", ActionBranchSwitch, repo)
	if gotSwitch != AssetsBranchSwitchGuidance {
		t.Fatalf("assets/ switch = %q, want %q", gotSwitch, AssetsBranchSwitchGuidance)
	}
	if strings.Contains(gotCreate, "Design docs:") || strings.Contains(gotSwitch, "Design docs:") {
		t.Fatalf("assets/ should not append docs/design/*.md list: create=%q switch=%q", gotCreate, gotSwitch)
	}
	if gotUnknown := BuildBranchGuidanceForAction("assets/card-portraits", BranchAction("merge"), repo); gotUnknown != "" {
		t.Fatalf("expected empty guidance for unknown action, got %q", gotUnknown)
	}
}

func TestBuildBranchGuidanceForAction_DocDualCopy(t *testing.T) {
	repo := t.TempDir()
	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("body"), 0o600); err != nil {
		t.Fatalf("write design doc: %v", err)
	}

	wantCreate := DocBranchCreateGuidance + " " + ConfirmationPolicyOwnerCheck + " " + DocBranchSwitchGuidance
	gotCreate := BuildBranchGuidanceForAction("doc/readme-sync", ActionBranchCreate, repo)
	if gotCreate != wantCreate {
		t.Fatalf("doc/ branch_create = %q, want %q", gotCreate, wantCreate)
	}
	gotSwitch := BuildBranchGuidanceForAction("doc/readme-sync", ActionBranchSwitch, repo)
	if gotSwitch != DocBranchSwitchGuidance {
		t.Fatalf("doc/ switch = %q, want %q", gotSwitch, DocBranchSwitchGuidance)
	}
	if strings.Contains(gotCreate, "Design docs:") || strings.Contains(gotSwitch, "Design docs:") {
		t.Fatalf("doc/ should not append docs/design/*.md list: create=%q switch=%q", gotCreate, gotSwitch)
	}
	if gotUnknown := BuildBranchGuidanceForAction("doc/readme-sync", BranchAction("merge"), repo); gotUnknown != "" {
		t.Fatalf("expected empty guidance for unknown action, got %q", gotUnknown)
	}
}

func TestBuildBranchGuidanceForActionWithTemplates_CreateCompositionEdgeCases(t *testing.T) {
	repo := t.TempDir()
	cases := []struct {
		name   string
		tpl    BranchGuidanceTemplates
		action BranchAction
		want   string
	}{
		{
			name:   "create composes both non-empty templates",
			tpl:    BranchGuidanceTemplates{OnCreate: "  init copy.  ", OnSwitch: "  rules copy.  "},
			action: ActionBranchCreate,
			want:   "init copy. rules copy.",
		},
		{
			name:   "create falls back when OnSwitch empty",
			tpl:    BranchGuidanceTemplates{OnCreate: "init only.", OnSwitch: "   "},
			action: ActionBranchCreate,
			want:   "init only.",
		},
		{
			name:   "create falls back when OnCreate empty",
			tpl:    BranchGuidanceTemplates{OnCreate: "", OnSwitch: "rules only."},
			action: ActionBranchCreate,
			want:   "rules only.",
		},
		{
			name:   "create deduplicates identical trimmed copy",
			tpl:    BranchGuidanceTemplates{OnCreate: "same copy.", OnSwitch: "  same copy.  "},
			action: ActionBranchCreate,
			want:   "same copy.",
		},
		{
			name:   "create returns empty when both empty",
			tpl:    BranchGuidanceTemplates{},
			action: ActionBranchCreate,
			want:   "",
		},
		{
			name:   "switch emits OnSwitch only",
			tpl:    BranchGuidanceTemplates{OnCreate: "init copy.", OnSwitch: "rules copy."},
			action: ActionBranchSwitch,
			want:   "rules copy.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildBranchGuidanceForActionWithTemplates("fix/edge", tc.action, repo, map[BranchPhase]BranchGuidanceTemplates{PhaseFix: tc.tpl})
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildFullReviewGuidance(t *testing.T) {
	if got := BuildFullReviewGuidance(PhaseReview); got != FullReviewGuidanceClosure {
		t.Fatalf("BuildFullReviewGuidance(PhaseReview) = %q, want %q", got, FullReviewGuidanceClosure)
	}
	if got := BuildFullReviewGuidance(PhaseFeature); got != FullReviewGuidanceGeneral {
		t.Fatalf("BuildFullReviewGuidance(PhaseFeature) = %q, want %q", got, FullReviewGuidanceGeneral)
	}
	if got := BuildFullReviewGuidance(PhaseUnknown); got != FullReviewGuidanceGeneral {
		t.Fatalf("BuildFullReviewGuidance(PhaseUnknown) = %q, want %q", got, FullReviewGuidanceGeneral)
	}
}

func TestNormalizeBranchRef(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"feature/v0.6.0-demo", "feature/v0.6.0-demo"},
		{"refs/heads/feature/v0.6.0-demo", "feature/v0.6.0-demo"},
		{"origin/feature/v0.6.0-demo", "feature/v0.6.0-demo"},
		{"refs/remotes/origin/feature/v0.6.0-demo", "feature/v0.6.0-demo"},
		{"master", "master"},
		{"", ""},
		{"HEAD", ""},
		{"head", ""},
		{"refs/tags/v0.6.0", ""},
		{"refs/pull/123/head", ""},
		{"828269d", ""},
		{"0123456789abcdef0123456789abcdef01234567", ""},
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", ""},
		{"feature/a~1", ""},
		{"feature/a^2", ""},
		{"master..feature/a", ""},
		{"feature/a@{1}", ""},
	}
	for _, tc := range cases {
		if got := NormalizeBranchRef(tc.in); got != tc.want {
			t.Errorf("NormalizeBranchRef(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBranchGuidanceTemplatesLanguageAgnostic(t *testing.T) {
	allTemplates := map[string]string{
		"DesignBranchCreateGuidance":   DesignBranchCreateGuidance,
		"DesignBranchSwitchGuidance":   DesignBranchSwitchGuidance,
		"FeatureBranchCreateGuidance":  FeatureBranchCreateGuidance,
		"FeatureBranchSwitchGuidance":  FeatureBranchSwitchGuidance,
		"FixBranchCreateGuidance":      FixBranchCreateGuidance,
		"FixBranchSwitchGuidance":      FixBranchSwitchGuidance,
		"ReviewBranchCreateGuidance":   ReviewBranchCreateGuidance,
		"ReviewBranchSwitchGuidance":   ReviewBranchSwitchGuidance,
		"DocBranchCreateGuidance":      DocBranchCreateGuidance,
		"DocBranchSwitchGuidance":      DocBranchSwitchGuidance,
		"AssetsBranchCreateGuidance":   AssetsBranchCreateGuidance,
		"AssetsBranchSwitchGuidance":   AssetsBranchSwitchGuidance,
		"DesignConfirmationPolicy":     DesignConfirmationPolicy,
		"ConfirmationPolicyOwnerCheck": ConfirmationPolicyOwnerCheck,
		"ConfirmationPolicyAutoRun":    ConfirmationPolicyAutoRun,
	}
	for name, tmpl := range allTemplates {
		for _, forbidden := range []string{"//Why:", "// Why:", "vet/lint/race"} {
			if strings.Contains(tmpl, forbidden) {
				t.Errorf("%s contains Go-specific %q wording: %q", name, forbidden, tmpl)
			}
		}
	}

	for name, tmpl := range map[string]string{
		"FeatureBranchSwitchGuidance": FeatureBranchSwitchGuidance,
		"FixBranchSwitchGuidance":     FixBranchSwitchGuidance,
	} {
		if !strings.Contains(tmpl, "native-syntax Why:") {
			t.Errorf("%s missing language-agnostic native-syntax Why: wording: %q", name, tmpl)
		}
		if !strings.Contains(tmpl, "static/lint/test checks (including race/concurrency checks where supported)") {
			t.Errorf("%s missing language-agnostic verification wording: %q", name, tmpl)
		}
	}
}

func TestConfirmationModeParsingAndNormalization(t *testing.T) {
	valid := []struct {
		in   string
		want ConfirmationMode
	}{
		{"owner_check", ConfirmationModeOwnerCheck},
		{"OWNER_CHECK", ConfirmationModeOwnerCheck},
		{"  auto_run  ", ConfirmationModeAutoRun},
		{"Auto_Run", ConfirmationModeAutoRun},
	}
	for _, tc := range valid {
		got, ok := ParseConfirmationMode(tc.in)
		if !ok || got != tc.want {
			t.Errorf("ParseConfirmationMode(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
		if norm := NormalizeConfirmationMode(tc.in); norm != tc.want {
			t.Errorf("NormalizeConfirmationMode(%q) = %q, want %q", tc.in, norm, tc.want)
		}
	}
	for _, invalid := range []string{"", "   ", "model_check", "auto", "manual"} {
		if got, ok := ParseConfirmationMode(invalid); ok || got != "" {
			t.Errorf("ParseConfirmationMode(%q) = (%q, %v), want (\"\", false)", invalid, got, ok)
		}
		if norm := NormalizeConfirmationMode(invalid); norm != ConfirmationModeOwnerCheck {
			t.Errorf("NormalizeConfirmationMode(%q) = %q, want %q", invalid, norm, ConfirmationModeOwnerCheck)
		}
	}
}

func TestBuildBranchGuidanceForActionWithMode_TwoTierAndImmutableHardGates(t *testing.T) {
	repo := t.TempDir()

	// 1. design/* stays hard-locked to owner_check even under auto_run.
	gotDesignAuto := BuildBranchGuidanceForActionWithMode("design/v0.6.2-kickoff", ActionBranchCreate, repo, ConfirmationModeAutoRun)
	if !strings.Contains(gotDesignAuto, DesignConfirmationPolicy) {
		t.Fatalf("expected design/* under auto_run to stay locked to DesignConfirmationPolicy, got %q", gotDesignAuto)
	}
	if strings.Contains(gotDesignAuto, ConfirmationPolicyAutoRun) {
		t.Fatalf("design/* must never emit auto_run policy, got %q", gotDesignAuto)
	}

	// 2. feature/, fix/, doc/, assets/ switch confirmation policy on branch_create,
	// while switch never injects confirmation policy.
	for _, branch := range []string{"feature/demo", "fix/bug", "doc/guide", "assets/icons"} {
		gotOwner := BuildBranchGuidanceForActionWithMode(branch, ActionBranchCreate, repo, ConfirmationModeOwnerCheck)
		if !strings.Contains(gotOwner, ConfirmationPolicyOwnerCheck) || strings.Contains(gotOwner, ConfirmationPolicyAutoRun) {
			t.Fatalf("%s owner_check create mismatch: %q", branch, gotOwner)
		}
		gotAuto := BuildBranchGuidanceForActionWithMode(branch, ActionBranchCreate, repo, ConfirmationModeAutoRun)
		if !strings.Contains(gotAuto, ConfirmationPolicyAutoRun) || strings.Contains(gotAuto, ConfirmationPolicyOwnerCheck) {
			t.Fatalf("%s auto_run create mismatch: %q", branch, gotAuto)
		}
		// auto_run OnCreate copy must not contain unconditional Owner-confirmation mandates.
		for _, forbidden := range []string{"with the Owner; align", "asking the Owner's preference", "confirm target", "context from the Owner"} {
			if strings.Contains(gotAuto, forbidden) {
				t.Fatalf("%s auto_run create contains contradictory unconditional confirmation wording %q: %q", branch, forbidden, gotAuto)
			}
		}
		// Unknown/empty mode fails safe to owner_check.
		gotFallback := BuildBranchGuidanceForActionWithMode(branch, ActionBranchCreate, repo, ConfirmationMode("bogus"))
		if gotFallback != gotOwner {
			t.Fatalf("%s unknown mode should fail safe to owner_check:\ngot:  %q\nwant: %q", branch, gotFallback, gotOwner)
		}
		// Switch omits confirmation policy in both modes.
		gotSwitchAuto := BuildBranchGuidanceForActionWithMode(branch, ActionBranchSwitch, repo, ConfirmationModeAutoRun)
		if strings.Contains(gotSwitchAuto, "Confirmation policy") {
			t.Fatalf("%s switch must not emit confirmation policy, got %q", branch, gotSwitchAuto)
		}
	}

	// 3. review/* does not inject branch_create confirmation policy and preserves
	// immutable hard gates (Owner approval before splitting findings & before merge).
	gotReviewAuto := BuildBranchGuidanceForActionWithMode("review/v0.6.2", ActionBranchCreate, repo, ConfirmationModeAutoRun)
	if strings.Contains(gotReviewAuto, "Confirmation policy") {
		t.Fatalf("review/* should not inject OnCreate confirmation policy, got %q", gotReviewAuto)
	}
	for name, text := range map[string]string{
		"ReviewBranchSwitchGuidance": ReviewBranchSwitchGuidance,
		"FullReviewGuidanceClosure":  FullReviewGuidanceClosure,
	} {
		if !strings.Contains(text, "explicit Owner approval") || !strings.Contains(text, "wait for Owner approval before merge or release") {
			t.Errorf("%s missing immutable Owner-approval hard gates (split/merge/release): %q", name, text)
		}
	}

	// 4. feature/ and fix/ preserve immutable Why: exemption approval gate and no auto-merge under auto_run.
	for _, branch := range []string{"feature/demo", "fix/bug"} {
		gotAuto := BuildBranchGuidanceForActionWithMode(branch, ActionBranchCreate, repo, ConfirmationModeAutoRun)
		if !strings.Contains(gotAuto, "obtain explicit Owner approval before adding exemption/trade-off Why: comments (never self-add)") {
			t.Errorf("%s under auto_run missing immutable Why: exemption approval gate: %q", branch, gotAuto)
		}
		if !strings.Contains(gotAuto, "wait for Owner approval before merge") {
			t.Errorf("%s under auto_run missing immutable no-auto-merge gate: %q", branch, gotAuto)
		}
	}
	if !strings.Contains(FullReviewGuidanceGeneral, "never auto-merge without Owner approval") {
		t.Errorf("FullReviewGuidanceGeneral missing no-auto-merge gate: %q", FullReviewGuidanceGeneral)
	}
	if !strings.Contains(DocBranchSwitchGuidance, "wait for Owner approval before merge") {
		t.Errorf("DocBranchSwitchGuidance missing no-auto-merge gate: %q", DocBranchSwitchGuidance)
	}
	if !strings.Contains(AssetsBranchSwitchGuidance, "record Owner [signoff] before merge") {
		t.Errorf("AssetsBranchSwitchGuidance missing Owner signoff gate: %q", AssetsBranchSwitchGuidance)
	}
}

func TestDiscoverDesignDocsOverflowAndUppercaseSuffix(t *testing.T) {
	repo := t.TempDir()
	designDir := filepath.Join(repo, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir design: %v", err)
	}
	for i := 0; i < MaxDesignDocs+2; i++ {
		ext := ".md"
		if i == 0 {
			ext = ".MD"
		}
		name := fmt.Sprintf("doc-%02d%s", i, ext)
		if err := os.WriteFile(filepath.Join(designDir, name), []byte("body"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	got := BuildBranchGuidance("feature/demo", repo)
	wantPrefix := fmt.Sprintf("Design docs (%d/%d):", MaxDesignDocs, MaxDesignDocs+2)
	if !strings.Contains(got, wantPrefix) || !strings.Contains(got, "doc-00.MD") {
		t.Fatalf("expected %q and doc-00.MD in guidance, got %q", wantPrefix, got)
	}
}

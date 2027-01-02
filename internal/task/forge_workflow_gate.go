package task

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// extractEvidenceTag splits a trailing "(evidence: <val>)" tag from a checkpoint line.
// It walks backwards from the final ')' with balanced-parenthesis depth counting to locate
// the matching opening '(' of the trailing group, then verifies that group starts with
// "(evidence:". This permits balanced parentheses inside notes while rejecting lines where
// an earlier "(evidence: ...)" is followed by another parenthesized group or unbalanced parens.
func extractEvidenceTag(text string) (string, string) {
	trimmed := strings.TrimSpace(text)
	if !strings.HasSuffix(trimmed, ")") {
		return trimmed, ""
	}
	depth := 0
	openIdx := -1
	for i := len(trimmed) - 1; i >= 0; i-- {
		switch trimmed[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				openIdx = i
			}
		}
		if openIdx >= 0 {
			break
		}
	}
	if openIdx < 0 || (openIdx > 0 && trimmed[openIdx-1] != ' ' && trimmed[openIdx-1] != '\t') {
		return trimmed, ""
	}
	if !strings.HasPrefix(trimmed[openIdx:], "(evidence:") {
		return trimmed, ""
	}
	ev := strings.TrimSpace(trimmed[openIdx+len("(evidence:") : len(trimmed)-1])
	if ev == "" {
		return trimmed, ""
	}
	return strings.TrimSpace(trimmed[:openIdx]), ev
}

func classifyEvidenceSource(evidence string) string {
	ev := strings.ToLower(strings.TrimSpace(evidence))
	if ev == "" {
		return ""
	}
	if strings.HasPrefix(ev, "external:") ||
		strings.HasSuffix(ev, "[external]") ||
		strings.HasSuffix(ev, "[unverified]") {
		return EvidenceSourceExternal
	}
	return EvidenceSourceControlPlane
}

// ParseIssueCheckpoints extracts standardized checkpoint items strictly from the
// bounded checkpoint section of an Issue body.
func ParseIssueCheckpoints(body string) []WorkflowCheckpointState {
	lines := strings.Split(body, "\n")
	start, end, _ := locateCheckpointSectionLines(lines)
	var items []WorkflowCheckpointState
	idx := 0
	for _, rawLine := range lines[start:end] {
		line := strings.TrimSpace(rawLine)
		m := checkpointLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		kind := strings.ToLower(m[2])
		if _, ok := validCheckpointKinds[kind]; !ok {
			continue
		}
		idx++
		checked := m[1] == "x" || m[1] == "X"
		text := strings.TrimSpace(m[3])
		text, evidence := extractEvidenceTag(text)
		items = append(items, WorkflowCheckpointState{
			Index:          idx,
			Kind:           kind,
			Checked:        checked,
			Text:           text,
			Evidence:       evidence,
			EvidenceSource: classifyEvidenceSource(evidence),
		})
	}
	return items
}

// EvaluateWorkflowGate checks whether all parsed checkpoints are completed and carry evidence
// (allowing explicit external evidence while surfacing it in ExternalEvidence).
func EvaluateWorkflowGate(issueNumber int, body string) *WorkflowGateResult {
	return EvaluateWorkflowGateWithOptions(issueNumber, body, false)
}

// EvaluateWorkflowGateWithOptions evaluates checkpoints and optionally requires control-plane verified evidence.
func EvaluateWorkflowGateWithOptions(issueNumber int, body string, requireVerified bool) *WorkflowGateResult {
	return EvaluateWorkflowGateWithVerifier(issueNumber, body, requireVerified, nil)
}

// EvaluateWorkflowGateWithVerifier evaluates checkpoints and, when requireVerified is true and
// isVerified is provided, confirms that control-plane evidence was recorded server-side rather
// than forged directly in the issue body.
func EvaluateWorkflowGateWithVerifier(issueNumber int, body string, requireVerified bool, isVerified func(kind, evidence string) bool) *WorkflowGateResult {
	cps := ParseIssueCheckpoints(body)
	res := &WorkflowGateResult{
		IssueNumber: issueNumber,
		TotalItems:  len(cps),
		Checkpoints: cps,
	}
	if len(cps) == 0 {
		res.Passed = false
		res.MissingItems = []string{"issue body contains no standardized checkpoints (- [ ] [research|dev|test|docs|review|signoff] ...)"}
		return res
	}
	for _, cp := range cps {
		if cp.Checked {
			res.CompletedItems++
		} else {
			res.MissingItems = append(res.MissingItems, fmt.Sprintf("#%d [%s] %s", cp.Index, cp.Kind, cp.Text))
		}
		//Why: Enforce (evidence: ...) in the PR gate only for machine-verifiable kinds
		// (review/test/docs). Human/subjective kinds (research/dev/signoff) still require a
		// traceable note or evidence_id when agents call check_item, while allowing the Owner
		// to tick checkboxes directly in the Forge UI without hand-typing an evidence tag.
		if cp.Checked && (cp.Kind == "review" || cp.Kind == "test" || cp.Kind == "docs") {
			if cp.Evidence == "" {
				res.MissingEvidence = append(res.MissingEvidence, fmt.Sprintf("#%d [%s] %s (missing verified evidence)", cp.Index, cp.Kind, cp.Text))
			} else if cp.EvidenceSource == EvidenceSourceExternal {
				res.ExternalEvidence = append(res.ExternalEvidence, fmt.Sprintf("#%d [%s] %s (%s)", cp.Index, cp.Kind, cp.Text, cp.Evidence))
				if requireVerified {
					res.MissingEvidence = append(res.MissingEvidence, fmt.Sprintf("#%d [%s] %s (external evidence rejected under require_verified_evidence)", cp.Index, cp.Kind, cp.Text))
				}
			} else if requireVerified {
				//Why: Fail closed when requireVerified is true and no server-side verifier
				// callback is supplied so forged non-external evidence strings cannot pass.
				if isVerified == nil || !isVerified(cp.Kind, cp.Evidence) {
					res.MissingEvidence = append(res.MissingEvidence, fmt.Sprintf("#%d [%s] %s (evidence %q not verified by control plane)", cp.Index, cp.Kind, cp.Text, cp.Evidence))
				}
			}
		}
	}
	res.Passed = len(res.MissingItems) == 0 && len(res.MissingEvidence) == 0
	return res
}

const maxVerifiedEvidenceEntries = 1024

type verifiedEvidenceEntry struct {
	recordedAt time.Time
	taskID     string
}

func verifiedEvidenceKey(project string, issueNumber int, kind, evidence string) string {
	normProj := strings.Trim(filepath.ToSlash(strings.TrimSpace(project)), "/")
	return fmt.Sprintf("%s|%d|%s|%s", normProj, issueNumber, strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(evidence))
}

// extractVerifiedEvidenceTaskID normalizes a verified evidence string (e.g. "rev-123 [verified]")
// back to its backing background task ID ("rev-123") for retention/eviction invalidation.
// Why: verifyCheckpointEvidence appends " [verified]" for display, while Manager prunes tasks
// by raw task ID; stripping the suffix ensures eviction invalidates real check_item records.
func extractVerifiedEvidenceTaskID(evidence string) string {
	trimmed := strings.TrimSpace(evidence)
	return strings.TrimSpace(strings.TrimSuffix(trimmed, " [verified]"))
}

func (m *Manager) recordVerifiedCheckpointEvidence(project string, issueNumber int, kind, evidence string) {
	if m == nil || strings.TrimSpace(evidence) == "" {
		return
	}
	trimmedEvidence := strings.TrimSpace(evidence)
	key := verifiedEvidenceKey(project, issueNumber, kind, trimmedEvidence)
	now := time.Now()
	m.mu.Lock()
	if m.verifiedEvidence == nil {
		m.verifiedEvidence = make(map[string]verifiedEvidenceEntry)
	}
	m.verifiedEvidence[key] = verifiedEvidenceEntry{
		recordedAt: now,
		taskID:     extractVerifiedEvidenceTaskID(trimmedEvidence),
	}
	m.pruneVerifiedEvidenceLocked(now)
	m.mu.Unlock()
}

// invalidateVerifiedEvidenceForTaskLocked drops any cached checkpoint evidence tied
// to an evicted background/review task ID so expired task records are not trusted indefinitely.
// Why: Keeping stale entries after BGTaskRetention/MaxRetainedBGTasks eviction allows unbounded
// memory growth and outlives the backing task audit trail.
func (m *Manager) invalidateVerifiedEvidenceForTaskLocked(taskID string) {
	if taskID == "" || len(m.verifiedEvidence) == 0 {
		return
	}
	for k, entry := range m.verifiedEvidence {
		if entry.taskID == taskID {
			delete(m.verifiedEvidence, k)
		}
	}
}

// pruneVerifiedEvidenceLocked expires entries older than BGTaskRetention and enforces
// a hard upper bound (maxVerifiedEvidenceEntries) by evicting the oldest entries.
func (m *Manager) pruneVerifiedEvidenceLocked(now time.Time) {
	if len(m.verifiedEvidence) == 0 {
		return
	}
	if m.limits.BGTaskRetention > 0 {
		cutoff := now.Add(-m.limits.BGTaskRetention)
		for k, entry := range m.verifiedEvidence {
			if entry.recordedAt.Before(cutoff) {
				delete(m.verifiedEvidence, k)
			}
		}
	}
	if len(m.verifiedEvidence) <= maxVerifiedEvidenceEntries {
		return
	}
	type evictItem struct {
		key string
		ts  time.Time
	}
	items := make([]evictItem, 0, len(m.verifiedEvidence))
	for k, entry := range m.verifiedEvidence {
		items = append(items, evictItem{key: k, ts: entry.recordedAt})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ts.Before(items[j].ts)
	})
	evictCount := len(items) - maxVerifiedEvidenceEntries
	for i := 0; i < evictCount; i++ {
		delete(m.verifiedEvidence, items[i].key)
	}
}

func (m *Manager) hasVerifiedCheckpointEvidence(project string, issueNumber int, kind, evidence string) bool {
	if m == nil || strings.TrimSpace(evidence) == "" {
		return false
	}
	key := verifiedEvidenceKey(project, issueNumber, kind, evidence)
	m.mu.Lock()
	entry, ok := m.verifiedEvidence[key]
	if ok && m.limits.BGTaskRetention > 0 && time.Since(entry.recordedAt) > m.limits.BGTaskRetention {
		delete(m.verifiedEvidence, key)
		ok = false
	}
	m.mu.Unlock()
	return ok
}

func (m *Manager) evaluateWorkflowGate(project string, issueNumber int, body string, requireVerified bool) *WorkflowGateResult {
	return EvaluateWorkflowGateWithVerifier(issueNumber, body, requireVerified, func(kind, evidence string) bool {
		return m.hasVerifiedCheckpointEvidence(project, issueNumber, kind, evidence)
	})
}

// validateSafeSingleLineArg rejects leading '-' (flag injection) and control/newline bytes.
func validateSafeSingleLineArg(val, field string) error {
	if val == "" {
		return nil
	}
	if strings.HasPrefix(val, "-") {
		return errcode.Newf(errcode.InvalidParams, "invalid %s %q: cannot start with '-'", field, val)
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return errcode.Newf(errcode.InvalidParams, "invalid %s: must be a single line without control characters", field)
	}
	return nil
}

// sanitizeEvidenceID validates a structured evidence_id (such as rev-... or bg-...)
// strictly so it cannot contain control bytes or parentheses.
// gitHasHeadStrict probes whether HEAD exists using safe.directory and managed
// process-group execution. Only exit status 1 with a live context is treated as
// an unborn HEAD; ownership/config errors and cancellations fail closed.
func gitHasHeadStrict(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) (bool, error) {
	args := make([]string, 0, 20)
	args = append(args, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot)
	if resolvedDir != "" && resolvedDir != repoRoot {
		args = append(args, "-c", "safe.directory="+resolvedDir)
	}
	args = append(args, "rev-parse", "--verify", "-q", "HEAD")
	cmd := exec.Command("git", args...)
	cmd.Dir = repoRoot
	cmd.Env = cmdEnv
	_, err := procutil.OutputWithContext(ctx, cmd)
	if err == nil {
		return true, nil
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

func sanitizeEvidenceID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00()") {
		return "", errcode.New(errcode.InvalidParams, "evidence_id cannot contain newlines, NUL bytes, or parentheses")
	}
	return trimmed, nil
}

// sanitizeEvidenceNote validates a human-readable checkpoint note so it cannot break
// single-line markdown checkpoints, inject forged `- [x]` lines, or embed nested
// "(evidence:" delimiters, while permitting ordinary punctuation including balanced parentheses.
func sanitizeEvidenceNote(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errcode.New(errcode.InvalidParams, "note cannot contain newlines or NUL bytes")
	}
	if strings.Contains(strings.ToLower(trimmed), "(evidence:") {
		return "", errcode.New(errcode.InvalidParams, "note cannot contain nested '(evidence:' delimiter")
	}
	depth := 0
	for _, r := range trimmed {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return "", errcode.New(errcode.InvalidParams, "note must have balanced parentheses")
			}
		}
	}
	if depth != 0 {
		return "", errcode.New(errcode.InvalidParams, "note must have balanced parentheses")
	}
	return trimmed, nil
}

// ApplyCheckpointUpdate marks the matched checkpoint as [x] with verified evidence tag.
func ApplyCheckpointUpdate(body string, itemIndex int, itemMatch, verifiedEvidence string) (string, WorkflowCheckpointState, error) {
	cleanEvidence, err := sanitizeEvidenceNote(verifiedEvidence)
	if err != nil {
		return "", WorkflowCheckpointState{}, err
	}
	if cleanEvidence == "" {
		return "", WorkflowCheckpointState{}, errcode.New(errcode.InvalidParams, "verifiedEvidence cannot be empty")
	}
	verifiedEvidence = cleanEvidence
	lines := strings.Split(body, "\n")
	start, end, _ := locateCheckpointSectionLines(lines)
	curIdx := 0
	matchedLine := -1
	var matchedState WorkflowCheckpointState

	for i := start; i < end; i++ {
		trimmed := strings.TrimSpace(lines[i])
		m := checkpointLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		kind := strings.ToLower(m[2])
		if _, ok := validCheckpointKinds[kind]; !ok {
			continue
		}
		curIdx++
		text, _ := extractEvidenceTag(m[3])
		isMatch := false
		if itemIndex > 0 && curIdx == itemIndex {
			isMatch = true
		} else if itemIndex <= 0 && itemMatch != "" && strings.Contains(strings.ToLower(text), strings.ToLower(strings.TrimSpace(itemMatch))) {
			isMatch = true
		}
		if isMatch {
			matchedLine = i
			matchedState = WorkflowCheckpointState{
				Index:          curIdx,
				Kind:           kind,
				Checked:        true,
				Text:           text,
				Evidence:       verifiedEvidence,
				EvidenceSource: classifyEvidenceSource(verifiedEvidence),
			}
			break
		}
	}

	if matchedLine < 0 {
		return "", WorkflowCheckpointState{}, errcode.Newf(errcode.InvalidParams, "checkpoint not found (item_index=%d item_match=%q)", itemIndex, itemMatch)
	}

	lines[matchedLine] = fmt.Sprintf("- [x] [%s] %s (evidence: %s)", matchedState.Kind, matchedState.Text, verifiedEvidence)
	return strings.Join(lines, "\n"), matchedState, nil
}

func (m *Manager) workflowCheckItem(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "check_item requires positive issue_number")
	}
	if req.ItemIndex <= 0 && strings.TrimSpace(req.ItemMatch) == "" {
		return nil, errcode.New(errcode.InvalidParams, "check_item requires item_index (1-based) or item_match")
	}

	body, err := m.fetchIssueBody(ctx, project, resolvedDir, platform, req.IssueNumber)
	if err != nil {
		return nil, err
	}

	// Find target checkpoint first so we know its [kind] before verifying evidence.
	cps := ParseIssueCheckpoints(body)
	var target *WorkflowCheckpointState
	for i := range cps {
		cp := &cps[i]
		if req.ItemIndex > 0 && cp.Index == req.ItemIndex {
			target = cp
			break
		}
		if req.ItemIndex <= 0 && strings.Contains(strings.ToLower(cp.Text), strings.ToLower(strings.TrimSpace(req.ItemMatch))) {
			target = cp
			break
		}
	}
	if target == nil {
		return nil, errcode.Newf(errcode.InvalidParams, "checkpoint not found in issue #%d (item_index=%d item_match=%q)", req.IssueNumber, req.ItemIndex, req.ItemMatch)
	}

	verifiedEvidence, resolvedSource, err := m.verifyCheckpointEvidence(ctx, project, repoRoot, resolvedDir, target.Kind, req.EvidenceID, req.Note, req.EvidenceSource)
	if err != nil {
		return nil, fmt.Errorf("cannot check [%s] item #%d without valid evidence: %w", target.Kind, target.Index, err)
	}

	updatedBody, _, err := ApplyCheckpointUpdate(body, target.Index, "", verifiedEvidence)
	if err != nil {
		return nil, err
	}

	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "edit", strconv.Itoa(req.IssueNumber), "--repo", slug, "--body", updatedBody}
	} else {
		cli = "tea"
		args = []string{"issues", "edit", strconv.Itoa(req.IssueNumber), "--repo", slug, "--description", updatedBody}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, "check_item edit", res)
	}

	if resolvedSource == EvidenceSourceControlPlane && verifiedEvidence != "" {
		m.recordVerifiedCheckpointEvidence(project, req.IssueNumber, target.Kind, verifiedEvidence)
	}

	gate := m.evaluateWorkflowGate(project, req.IssueNumber, updatedBody, m.controlPolicy.forgeWorkflow.RequireVerifiedEvidence)
	return applySyncLogFields(&ForgeWorkflowResult{
		Action:           "check_item",
		Platform:         platform,
		Project:          project,
		IssueNumber:      req.IssueNumber,
		VerifiedEvidence: verifiedEvidence,
		EvidenceSource:   resolvedSource,
		Gate:             gate,
		CLIOutput:        strings.TrimSpace(res.Output),
	}, res), nil
}

func (m *Manager) verifyCheckpointEvidence(ctx context.Context, project, repoRoot, resolvedDir, kind, evidenceID, note, evidenceSource string) (string, string, error) {
	evID := strings.TrimSpace(evidenceID)
	noteClean := strings.TrimSpace(note)
	normProj := strings.Trim(filepath.ToSlash(strings.TrimSpace(project)), "/")

	source := strings.ToLower(strings.TrimSpace(evidenceSource))
	switch source {
	case "", EvidenceSourceControlPlane:
		// default: verify against control-plane records below
	case EvidenceSourceExternal:
		var parts []string
		if evID != "" {
			cleanID, err := sanitizeEvidenceID(evID)
			if err != nil {
				return "", "", err
			}
			parts = append(parts, cleanID)
		}
		if noteClean != "" {
			cleanNote, err := sanitizeEvidenceNote(noteClean)
			if err != nil {
				return "", "", err
			}
			parts = append(parts, cleanNote)
		}
		summary := strings.TrimSpace(strings.Join(parts, " - "))
		for strings.HasPrefix(strings.ToLower(summary), "external:") {
			summary = strings.TrimSpace(summary[len("external:"):])
		}
		if summary == "" {
			return "", "", errcode.Newf(errcode.InvalidParams, "evidence_source=%q requires a non-empty note or evidence_id describing the external evidence for [%s]", EvidenceSourceExternal, kind)
		}
		return "external: " + summary, EvidenceSourceExternal, nil
	default:
		return "", "", errcode.Newf(errcode.InvalidParams, "invalid evidence_source %q (must be %q or %q)", evidenceSource, EvidenceSourceControlPlane, EvidenceSourceExternal)
	}

	switch kind {
	case "review":
		// Require a real completed rev-* task in this Manager for this project.
		tasks := m.ListBG()
		for _, t := range tasks {
			if !strings.HasPrefix(t.ID, "rev-") {
				continue
			}
			if strings.Trim(filepath.ToSlash(t.Project), "/") != normProj {
				continue
			}
			if evID != "" && t.ID != evID {
				continue
			}
			if t.Status == BGStatusCompleted && t.ExitCode == 0 {
				return t.ID + " [verified]", EvidenceSourceControlPlane, nil
			}
		}
		if evID != "" {
			return "", "", errcode.Newf(errcode.PolicyBlocked, "no completed review_code task %q found for project %q (or pass evidence_source=%q with a traceable note/evidence_id)", evID, project, EvidenceSourceExternal)
		}
		return "", "", errcode.Newf(errcode.PolicyBlocked, "no completed review_code (rev-*) record found for project %q; run review_code first (or pass evidence_source=%q with a traceable note/evidence_id)", project, EvidenceSourceExternal)

	case "test":
		// Require a real completed start_bg shell task for this project (excluding clone/devcontainer/subagent/review tasks).
		//Why: Also require the command to invoke a recognized test/lint/check runner so trivial commands like "echo ok" cannot forge [test] evidence.
		tasks := m.ListBG()
		for _, t := range tasks {
			if t.Kind != BGTaskKindShell {
				continue
			}
			if strings.Trim(filepath.ToSlash(t.Project), "/") != normProj {
				continue
			}
			if evID != "" && t.ID != evID {
				continue
			}
			if !isRecognizedTestCommand(t.Command) {
				continue
			}
			if t.Status == BGStatusCompleted && t.ExitCode == 0 {
				return t.ID + " [verified]", EvidenceSourceControlPlane, nil
			}
		}
		if evID != "" {
			return "", "", errcode.Newf(errcode.PolicyBlocked, "no passing background test task %q found for project %q (or pass evidence_source=%q with a traceable note/evidence_id)", evID, project, EvidenceSourceExternal)
		}
		return "", "", errcode.Newf(errcode.PolicyBlocked, "no passing background test task record found for project %q; run tests via start_bg first (or pass evidence_source=%q with a traceable note/evidence_id)", project, EvidenceSourceExternal)

	case "docs":
		// Link with #129 bilingual parity & top-link checks on staged/modified/HEAD docs.
		if err := security.ValidateRepoGitConfig(resolvedDir); err != nil {
			return "", "", wrapErrCode(errcode.PolicyBlocked, "repository git config blocked", err)
		}
		cmdEnv := security.SetEnvPairs(security.StripAmbientGitRepoEnv(m.output.FilterEnv(os.Environ())), security.SafeGitEnvPairs())
		staged, err := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--cached", "--name-only", "-z"})
		if err != nil {
			return "", "", fmt.Errorf("inspect staged files for docs check: %w", err)
		}
		//Why: Resolve per-project overrides before clearing branch gates so Projects[...]
		// cannot re-enable AllowedBranchPrefixes/EnforceDocBranchOnly or disable docs checks
		// via Enabled=false on the staged path, while preserving project-specific doc rules.
		eff := resolveEffectiveGitCommitPolicy(m.controlPolicy.gitCommitPolicy, project)
		reqParity := eff.requireBilingualParity
		chkLinks := eff.checkBilingualLinks
		enforceDocOnly := false
		enforceDesignOnly := false
		designDocMaxBytes := int64(0)
		tmpPolicy := GitCommitPolicy{
			Enabled:                 true,
			RequireBilingualParity:  &reqParity,
			CheckBilingualLinks:     &chkLinks,
			EnforceDocBranchOnly:    &enforceDocOnly,
			EnforceDesignBranchOnly: &enforceDesignOnly,
			DesignDocMaxBytes:       &designDocMaxBytes,
			AllowedBranchPrefixes:   nil,
			PublicSurfaceGlobs:      append([]string(nil), eff.publicSurfaceGlobs...),
			DocGlobs:                append([]string(nil), eff.docGlobs...),
			DocsReviewedTrailer:     eff.docsReviewedTrailer,
			Projects:                nil,
		}
		//Why: Evaluate staged, unstaged/untracked, and HEAD layers without letting a
		// non-public staged edit mask unstaged or untracked public-surface changes.
		if len(staged) > 0 {
			if err := m.evaluateGitCommitPolicyWithOverride(ctx, repoRoot, resolvedDir, project, []string{"commit", "-m", "docs check"}, cmdEnv, tmpPolicy); err != nil {
				return "", "", err
			}
		}
		modified, modErr := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--name-only", "-z"})
		if modErr != nil {
			return "", "", fmt.Errorf("inspect modified files for docs check: %w", modErr)
		}
		untracked, untrackedErr := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"ls-files", "--others", "--exclude-standard", "-z"})
		if untrackedErr != nil {
			return "", "", fmt.Errorf("inspect untracked files for docs check: %w", untrackedErr)
		}
		worktreeFiles := mergeUniqueSorted(modified, untracked)
		if len(worktreeFiles) > 0 {
			if docsErr := checkBilingualDocsOnFiles(repoRoot, worktreeFiles, tmpPolicy, project); docsErr != nil {
				return "", "", docsErr
			}
			//Why: Enforce public-surface doc-alignment on unstaged and untracked file sets
			// identically to the staged path so callers cannot bypass docs_reviewed_trailer
			// or doc_globs checks by leaving changes unstaged or untracked.
			effLayer := resolveEffectiveGitCommitPolicy(tmpPolicy, project)
			if err := checkPublicSurfaceDocAlignment(worktreeFiles, effLayer, nil); err != nil {
				return "", "", err
			}
		}
		//Why: Always inspect HEAD when it exists (independent of staged/worktree layers)
		// so an untracked scratch file or unrelated non-public edit cannot bypass
		// HEAD's Docs-Reviewed trailer and doc-glob checks.
		hasHead, headCheckErr := gitHasHeadStrict(ctx, repoRoot, resolvedDir, cmdEnv)
		if headCheckErr != nil {
			return "", "", fmt.Errorf("probe HEAD for docs check: %w", headCheckErr)
		}
		if hasHead {
			//Why: Pass --root and -m to diff-tree so root commits and merge commits
			// still enumerate their changed files instead of returning an empty list.
			headFilesRaw, headErr := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff-tree", "--root", "-m", "--no-commit-id", "--name-only", "-r", "-z", "HEAD"})
			if headErr != nil {
				return "", "", fmt.Errorf("inspect HEAD files for docs check: %w", headErr)
			}
			headFiles := mergeUniqueSorted(headFilesRaw, nil)
			if len(headFiles) > 0 {
				//Why: When verifying docs evidence against HEAD, read blobs and sibling existence
				// from the HEAD tree rather than the working tree so untracked siblings cannot
				// mask missing bilingual pairs or broken links in the committed tree.
				if docsErr := checkBilingualDocsOnRef(ctx, repoRoot, resolvedDir, cmdEnv, "HEAD", headFiles, tmpPolicy, project); docsErr != nil {
					return "", "", docsErr
				}
				effLayer := resolveEffectiveGitCommitPolicy(tmpPolicy, project)
				loadMsg := func() (string, error) {
					return readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, "HEAD")
				}
				if err := checkPublicSurfaceDocAlignment(headFiles, effLayer, loadMsg); err != nil {
					return "", "", err
				}
			}
		}
		if evID != "" {
			cleanEV, err := sanitizeEvidenceID(evID)
			if err != nil {
				return "", "", err
			}
			return "docs-verified:" + cleanEV, EvidenceSourceControlPlane, nil
		}
		return "docs-verified", EvidenceSourceControlPlane, nil

	default:
		//Why: research, dev, and signoff record human/design/UX traceability via a
		// non-empty note or evidence_id rather than binding to a bg-*/rev-* task.
		if evID != "" {
			cleanID, err := sanitizeEvidenceID(evID)
			if err != nil {
				return "", "", err
			}
			return cleanID, EvidenceSourceControlPlane, nil
		}
		if noteClean != "" {
			cleanNote, err := sanitizeEvidenceNote(noteClean)
			if err != nil {
				return "", "", err
			}
			return cleanNote, EvidenceSourceControlPlane, nil
		}
		return "", "", errcode.Newf(errcode.PolicyBlocked, "provide evidence_id or note to record traceable evidence for [%s]", kind)
	}
}

func (m *Manager) workflowVerifyGate(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "verify_gate requires positive issue_number")
	}
	body, err := m.fetchIssueBody(ctx, project, resolvedDir, platform, req.IssueNumber)
	if err != nil {
		return nil, err
	}
	gate := m.evaluateWorkflowGate(project, req.IssueNumber, body, m.controlPolicy.forgeWorkflow.RequireVerifiedEvidence)
	return &ForgeWorkflowResult{
		Action:      "verify_gate",
		Platform:    platform,
		Project:     project,
		IssueNumber: req.IssueNumber,
		Gate:        gate,
	}, nil
}

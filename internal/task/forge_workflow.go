package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	ForgePlatformGitHub = "github"
	ForgePlatformGitea  = "gitea"

	EvidenceSourceControlPlane = "control_plane"
	EvidenceSourceExternal     = "external"

	defaultWorkflowTemplateDir = ".workspace-mcp/templates"
	maxWorkflowTemplateBytes   = 64 * 1024

	defaultWorkflowListLimit = 30
	maxWorkflowListLimit     = 100
)

// ForgeWorkflowPolicy configures the forge_workflow engine and PR gate.
type ForgeWorkflowPolicy struct {
	PRGateEnabled           bool
	RequireVerifiedEvidence bool
	ExemptPrefixes          []string
	TemplateDir             string
}

// WorkflowCheckpointInput defines one structured checkpoint item for create_issue.
type WorkflowCheckpointInput struct {
	Kind string `json:"kind"` // research, dev, test, docs, review
	Text string `json:"text"`
}

// ReleaseNotesLang holds the 4 standardized release note sections for one language.
type ReleaseNotesLang struct {
	BehaviorChanges []string `json:"behavior_changes,omitempty"`
	NewFeatures     []string `json:"new_features,omitempty"`
	BugFixes        []string `json:"bug_fixes,omitempty"`
	Improvements    []string `json:"improvements,omitempty"`
}

// ForgeWorkflowRequest is the unified request for Manager.RunForgeWorkflow.
type ForgeWorkflowRequest struct {
	Action   string
	WorkDir  string
	Project  string
	Platform string // optional: "github" | "gitea" (auto-detected if empty)

	// create_milestone / create_issue / create_release
	Title       string
	Description string
	DueOn       string // YYYY-MM-DD (milestone)

	// list_milestones / list_issues
	State string // optional: "open" | "closed" | "all" (default "open")
	Limit int    // optional: max items returned (default 30, max 100)

	// create_issue
	Background  string
	Scope       string
	Invariants  string
	Checkpoints []WorkflowCheckpointInput
	Milestone   string
	Labels      []string

	// check_item / verify_gate
	IssueNumber    int
	ItemIndex      int    // 1-based checkpoint index
	ItemMatch      string // substring match if ItemIndex == 0
	EvidenceID     string
	Note           string
	EvidenceSource string // optional: "control_plane" (default) | "external"

	// create_release
	Tag        string
	Target     string
	Draft      bool
	Prerelease bool
	DryRun     bool
	ZH         *ReleaseNotesLang
	EN         *ReleaseNotesLang
}

// ForgeMilestoneItem is a normalized compact milestone summary returned by list_milestones.
type ForgeMilestoneItem struct {
	Number       int    `json:"number,omitempty"`
	Title        string `json:"title"`
	State        string `json:"state,omitempty"`
	DueOn        string `json:"due_on,omitempty"`
	OpenIssues   int    `json:"open_issues"`
	ClosedIssues int    `json:"closed_issues"`
	Description  string `json:"description,omitempty"`
}

// ForgeIssueItem is a normalized compact issue summary returned by list_issues.
type ForgeIssueItem struct {
	Number    int      `json:"number"`
	Title     string   `json:"title"`
	State     string   `json:"state,omitempty"`
	Milestone string   `json:"milestone,omitempty"`
	Labels    []string `json:"labels,omitempty"`
	URL       string   `json:"url,omitempty"`
}

// ForgeWorkflowResult is returned by Manager.RunForgeWorkflow.
type ForgeWorkflowResult struct {
	Action           string                `json:"action"`
	Platform         string                `json:"platform"`
	Project          string                `json:"project"`
	DryRun           bool                  `json:"dry_run,omitempty"`
	RenderedBody     string                `json:"rendered_body,omitempty"`
	CLIOutput        string                `json:"cli_output,omitempty"`
	IssueNumber      int                   `json:"issue_number,omitempty"`
	VerifiedEvidence string                `json:"verified_evidence,omitempty"`
	EvidenceSource   string                `json:"evidence_source,omitempty"`
	Gate             *WorkflowGateResult   `json:"gate,omitempty"`
	Milestones       *[]ForgeMilestoneItem `json:"milestones,omitempty"`
	Issues           *[]ForgeIssueItem     `json:"issues,omitempty"`
}

// WorkflowCheckpointState represents a parsed checkpoint line from an Issue body.
type WorkflowCheckpointState struct {
	Index          int    `json:"index"`
	Kind           string `json:"kind"`
	Checked        bool   `json:"checked"`
	Text           string `json:"text"`
	Evidence       string `json:"evidence,omitempty"`
	EvidenceSource string `json:"evidence_source,omitempty"`
}

// WorkflowGateResult reports checkpoint completion and evidence verification for an Issue.
type WorkflowGateResult struct {
	Passed           bool                      `json:"passed"`
	IssueNumber      int                       `json:"issue_number"`
	TotalItems       int                       `json:"total_items"`
	CompletedItems   int                       `json:"completed_items"`
	MissingItems     []string                  `json:"missing_items,omitempty"`
	MissingEvidence  []string                  `json:"missing_evidence,omitempty"`
	ExternalEvidence []string                  `json:"external_evidence,omitempty"`
	Checkpoints      []WorkflowCheckpointState `json:"checkpoints,omitempty"`
}

var (
	validCheckpointKinds = map[string]struct{}{
		"research": {},
		"dev":      {},
		"test":     {},
		"docs":     {},
		"review":   {},
	}
	checkpointLineRe = regexp.MustCompile(`^-\s*\[([ xX])\]\s*\[([a-zA-Z]+)\]\s*(.+)$`)
	issueLinkRe      = regexp.MustCompile(`(?i)\b(?:closes|fixes|resolves)\s+#(\d+)\b`)
	semverTagRe      = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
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

// RenderIssueBody validates structured fields and renders the standardized issue Markdown,
// honoring an optional repo-local template under <template_dir>/issue.md (read via os.OpenRoot).
func RenderIssueBody(repoRoot, templateDir string, req ForgeWorkflowRequest) (string, error) {
	if strings.TrimSpace(req.Title) == "" {
		return "", errors.New("create_issue requires non-empty title")
	}
	if strings.TrimSpace(req.Background) == "" {
		return "", errors.New("create_issue requires non-empty background")
	}
	if strings.TrimSpace(req.Scope) == "" {
		return "", errors.New("create_issue requires non-empty scope")
	}
	if len(req.Checkpoints) == 0 {
		return "", errors.New("create_issue requires at least one structured checkpoint")
	}

	var cpLines []string
	for i, cp := range req.Checkpoints {
		kind := strings.ToLower(strings.TrimSpace(cp.Kind))
		if _, ok := validCheckpointKinds[kind]; !ok {
			return "", fmt.Errorf("checkpoint %d has invalid kind %q (must be research, dev, test, docs, or review)", i+1, cp.Kind)
		}
		text := strings.TrimSpace(cp.Text)
		if text == "" {
			return "", fmt.Errorf("checkpoint %d text cannot be empty", i+1)
		}
		if strings.ContainsAny(cp.Text, "\r\n\x00") {
			return "", fmt.Errorf("checkpoint %d text must be a single line without CR/LF/NUL characters", i+1)
		}
		cpLines = append(cpLines, fmt.Sprintf("- [ ] [%s] %s", kind, text))
	}
	checkpointsBlock := strings.Join(cpLines, "\n")
	invariants := strings.TrimSpace(req.Invariants)
	if invariants == "" {
		invariants = "- Follow workspace-mcp security boundaries and bilingual documentation alignment."
	}

	if tpl := loadRepoIssueTemplate(repoRoot, templateDir); tpl != "" {
		repl := strings.NewReplacer(
			"{{title}}", strings.TrimSpace(req.Title),
			"{{background}}", strings.TrimSpace(req.Background),
			"{{scope}}", strings.TrimSpace(req.Scope),
			"{{invariants}}", invariants,
			"{{checkpoints}}", checkpointsBlock,
		)
		rendered := repl.Replace(tpl)
		if !strings.Contains(rendered, "## 检查点 / Checkpoints") {
			rendered = strings.TrimRight(rendered, "\n") + "\n\n## 检查点 / Checkpoints\n\n" + checkpointsBlock + "\n"
		}
		return rendered, nil
	}

	var b strings.Builder
	b.WriteString("## 背景 / Background\n\n")
	b.WriteString(strings.TrimSpace(req.Background))
	b.WriteString("\n\n## 目标与方案 / Proposed Scope\n\n")
	b.WriteString(strings.TrimSpace(req.Scope))
	b.WriteString("\n\n## 安全与工程边界 / Invariants\n\n")
	b.WriteString(invariants)
	b.WriteString("\n\n## 检查点 / Checkpoints\n\n")
	b.WriteString(checkpointsBlock)
	b.WriteString("\n")
	return b.String(), nil
}

func loadRepoIssueTemplate(repoRoot, templateDir string) string {
	if strings.TrimSpace(repoRoot) == "" {
		return ""
	}
	dir := strings.TrimSpace(templateDir)
	if dir == "" {
		dir = defaultWorkflowTemplateDir
	}
	dir = strings.Trim(filepath.ToSlash(dir), "/")
	if dir == "" || strings.HasPrefix(dir, "/") || strings.Contains(dir, "..") {
		return ""
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return ""
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(dir + "/issue.md")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxWorkflowTemplateBytes))
	if err != nil {
		return ""
	}
	return string(data)
}

// RenderBilingualReleaseNotes validates both Chinese and English sections and renders
// the fixed bilingual Release Notes Markdown template.
func RenderBilingualReleaseNotes(tag, title string, zh, en *ReleaseNotesLang) (string, error) {
	if !semverTagRe.MatchString(strings.TrimSpace(tag)) {
		return "", fmt.Errorf("invalid release tag %q (expected semver tag like v0.5.0)", tag)
	}
	if strings.TrimSpace(title) == "" {
		return "", errors.New("create_release requires non-empty title")
	}
	if zh == nil || !hasAnyReleaseItem(zh) {
		return "", errors.New("create_release requires non-empty Chinese (zh) release notes")
	}
	if en == nil || !hasAnyReleaseItem(en) {
		return "", errors.New("create_release requires non-empty English (en) release notes")
	}

	var b strings.Builder
	b.WriteString("## 简体中文\n\n")
	writeReleaseSection(&b, "### 行为变更 / Breaking Changes", zh.BehaviorChanges)
	writeReleaseSection(&b, "### 新增功能", zh.NewFeatures)
	writeReleaseSection(&b, "### 问题修复", zh.BugFixes)
	writeReleaseSection(&b, "### 改进优化", zh.Improvements)

	b.WriteString("---\n\n## English\n\n")
	writeReleaseSection(&b, "### Behavior Changes / Breaking Changes", en.BehaviorChanges)
	writeReleaseSection(&b, "### New Features", en.NewFeatures)
	writeReleaseSection(&b, "### Bug Fixes", en.BugFixes)
	writeReleaseSection(&b, "### Improvements", en.Improvements)

	return strings.TrimRight(b.String(), "\n") + "\n", nil
}

func hasAnyReleaseItem(sec *ReleaseNotesLang) bool {
	if sec == nil {
		return false
	}
	for _, list := range [][]string{sec.BehaviorChanges, sec.NewFeatures, sec.BugFixes, sec.Improvements} {
		for _, item := range list {
			if strings.TrimSpace(item) != "" {
				return true
			}
		}
	}
	return false
}

func writeReleaseSection(b *strings.Builder, heading string, items []string) {
	var clean []string
	for _, it := range items {
		if t := strings.TrimSpace(it); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return
	}
	b.WriteString(heading)
	b.WriteString("\n\n")
	for _, it := range clean {
		b.WriteString("- ")
		b.WriteString(it)
		b.WriteString("\n")
	}
	b.WriteString("\n")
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

// ParseIssueCheckpoints extracts standardized checkpoint items from an Issue body.
func ParseIssueCheckpoints(body string) []WorkflowCheckpointState {
	var items []WorkflowCheckpointState
	idx := 0
	for _, rawLine := range strings.Split(body, "\n") {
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
		res.MissingItems = []string{"issue body contains no standardized checkpoints (- [ ] [research|dev|test|docs|review] ...)"}
		return res
	}
	for _, cp := range cps {
		if cp.Checked {
			res.CompletedItems++
		} else {
			res.MissingItems = append(res.MissingItems, fmt.Sprintf("#%d [%s] %s", cp.Index, cp.Kind, cp.Text))
		}
		if cp.Checked && (cp.Kind == "review" || cp.Kind == "test" || cp.Kind == "docs") {
			if cp.Evidence == "" {
				res.MissingEvidence = append(res.MissingEvidence, fmt.Sprintf("#%d [%s] %s (missing verified evidence)", cp.Index, cp.Kind, cp.Text))
			} else if cp.EvidenceSource == EvidenceSourceExternal {
				res.ExternalEvidence = append(res.ExternalEvidence, fmt.Sprintf("#%d [%s] %s (%s)", cp.Index, cp.Kind, cp.Text, cp.Evidence))
				if requireVerified {
					res.MissingEvidence = append(res.MissingEvidence, fmt.Sprintf("#%d [%s] %s (external evidence rejected under require_verified_evidence)", cp.Index, cp.Kind, cp.Text))
				}
			} else if requireVerified && isVerified != nil && !isVerified(cp.Kind, cp.Evidence) {
				res.MissingEvidence = append(res.MissingEvidence, fmt.Sprintf("#%d [%s] %s (evidence %q not verified by control plane)", cp.Index, cp.Kind, cp.Text, cp.Evidence))
			}
		}
	}
	res.Passed = len(res.MissingItems) == 0 && len(res.MissingEvidence) == 0
	return res
}

func verifiedEvidenceKey(project string, issueNumber int, kind, evidence string) string {
	normProj := strings.Trim(filepath.ToSlash(strings.TrimSpace(project)), "/")
	return fmt.Sprintf("%s|%d|%s|%s", normProj, issueNumber, strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(evidence))
}

func (m *Manager) recordVerifiedCheckpointEvidence(project string, issueNumber int, kind, evidence string) {
	if m == nil || strings.TrimSpace(evidence) == "" {
		return
	}
	key := verifiedEvidenceKey(project, issueNumber, kind, evidence)
	m.mu.Lock()
	if m.verifiedEvidence == nil {
		m.verifiedEvidence = make(map[string]struct{})
	}
	m.verifiedEvidence[key] = struct{}{}
	m.mu.Unlock()
}

func (m *Manager) hasVerifiedCheckpointEvidence(project string, issueNumber int, kind, evidence string) bool {
	if m == nil || strings.TrimSpace(evidence) == "" {
		return false
	}
	key := verifiedEvidenceKey(project, issueNumber, kind, evidence)
	m.mu.Lock()
	_, ok := m.verifiedEvidence[key]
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
		return fmt.Errorf("invalid %s %q: cannot start with '-'", field, val)
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("invalid %s: must be a single line without control characters", field)
	}
	return nil
}

// sanitizeEvidenceID validates a structured evidence_id (such as rev-... or bg-...)
// strictly so it cannot contain control bytes or parentheses.
func sanitizeEvidenceID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00()") {
		return "", errors.New("evidence_id cannot contain newlines, NUL bytes, or parentheses")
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
		return "", errors.New("note cannot contain newlines or NUL bytes")
	}
	if strings.Contains(strings.ToLower(trimmed), "(evidence:") {
		return "", errors.New("note cannot contain nested '(evidence:' delimiter")
	}
	depth := 0
	for _, r := range trimmed {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return "", errors.New("note must have balanced parentheses")
			}
		}
	}
	if depth != 0 {
		return "", errors.New("note must have balanced parentheses")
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
		return "", WorkflowCheckpointState{}, errors.New("verifiedEvidence cannot be empty")
	}
	verifiedEvidence = cleanEvidence
	lines := strings.Split(body, "\n")
	curIdx := 0
	matchedLine := -1
	var matchedState WorkflowCheckpointState

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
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
		return "", WorkflowCheckpointState{}, fmt.Errorf("checkpoint not found (item_index=%d item_match=%q)", itemIndex, itemMatch)
	}

	lines[matchedLine] = fmt.Sprintf("- [x] [%s] %s (evidence: %s)", matchedState.Kind, matchedState.Text, verifiedEvidence)
	return strings.Join(lines, "\n"), matchedState, nil
}

// RunForgeWorkflow executes a unified template-enforced workflow action over gh (GitHub) or tea (Gitea).
func (m *Manager) RunForgeWorkflow(ctx context.Context, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	resolvedDir, err := m.guard.ResolveDir(req.WorkDir)
	if err != nil {
		return nil, err
	}
	project, err := m.resolveCanonicalProject(req.Project, req.WorkDir, resolvedDir)
	if err != nil {
		return nil, err
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))
	platform, err := m.detectForgePlatform(project, req.Platform)
	if err != nil {
		return nil, err
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "list_milestones":
		return m.workflowListMilestones(ctx, project, resolvedDir, platform, req)
	case "list_issues":
		return m.workflowListIssues(ctx, project, resolvedDir, platform, req)
	case "create_milestone":
		return m.workflowCreateMilestone(ctx, project, resolvedDir, platform, req)
	case "create_issue":
		return m.workflowCreateIssue(ctx, project, repoRoot, resolvedDir, platform, req)
	case "check_item":
		return m.workflowCheckItem(ctx, project, repoRoot, resolvedDir, platform, req)
	case "verify_gate":
		return m.workflowVerifyGate(ctx, project, resolvedDir, platform, req)
	case "create_release":
		return m.workflowCreateRelease(ctx, project, resolvedDir, platform, req)
	default:
		return nil, fmt.Errorf("invalid forge_workflow action %q (must be list_milestones, list_issues, create_milestone, create_issue, check_item, verify_gate, or create_release)", req.Action)
	}
}

func normalizeForgeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(hostOnly, "[]")
	}
	return strings.Trim(h, "[]")
}

func (m *Manager) detectForgePlatform(project, explicit string) (string, error) {
	if p := strings.ToLower(strings.TrimSpace(explicit)); p != "" {
		switch p {
		case ForgePlatformGitHub, ForgePlatformGitea:
			return p, nil
		default:
			return "", fmt.Errorf("invalid platform %q (must be github or gitea)", explicit)
		}
	}
	host := normalizeForgeHost(extractHostFromProjectID(project))
	if host == "" || host == "github.com" || strings.HasSuffix(host, ".github.com") {
		return ForgePlatformGitHub, nil
	}
	if creds := m.controlCredentials(); creds != nil && creds.ghHost != "" && host == normalizeForgeHost(creds.ghHost) {
		return ForgePlatformGitHub, nil
	}
	return ForgePlatformGitea, nil
}

func splitHostOwnerRepo(project string) (string, string, string, error) {
	parts := strings.Split(strings.Trim(filepath.ToSlash(strings.TrimSpace(project)), "/"), "/")
	if len(parts) < 3 {
		return "", "", "", fmt.Errorf("cannot derive owner/repo from project %q", project)
	}
	return parts[0], parts[1], parts[2], nil
}

func splitOwnerRepo(project string) (string, string, error) {
	_, owner, repo, err := splitHostOwnerRepo(project)
	if err != nil {
		return "", "", err
	}
	return owner, repo, nil
}

func (m *Manager) workflowCreateMilestone(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	title := strings.TrimSpace(req.Title)
	desc := strings.TrimSpace(req.Description)
	if title == "" {
		return nil, errors.New("create_milestone requires non-empty title")
	}
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	if desc == "" {
		return nil, errors.New("create_milestone requires non-empty description")
	}
	dueOn := strings.TrimSpace(req.DueOn)
	if dueOn != "" {
		if _, err := time.Parse("2006-01-02", dueOn); err != nil {
			return nil, fmt.Errorf("invalid due_on %q (expected YYYY-MM-DD)", dueOn)
		}
	}

	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		owner, repo, err := splitOwnerRepo(project)
		if err != nil {
			return nil, err
		}
		cli = "gh"
		ctx = withInternalForgeWorkflow(ctx)
		args = []string{"api", fmt.Sprintf("repos/%s/%s/milestones", owner, repo), "-X", "POST", "-f", "title=" + title, "-f", "description=" + desc}
		if dueOn != "" {
			args = append(args, "-f", "due_on="+dueOn+"T23:59:59Z")
		}
	} else {
		cli = "tea"
		args = []string{"milestones", "create", "--title", title, "--description", desc}
		if dueOn != "" {
			args = append(args, "--deadline", dueOn)
		}
	}

	res, err := m.RunControlCLI(ctx, project, resolvedDir, cli, args, 0)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s create_milestone failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{
		Action:    "create_milestone",
		Platform:  platform,
		Project:   project,
		CLIOutput: strings.TrimSpace(res.Output),
	}, nil
}

func (m *Manager) workflowCreateIssue(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	body, err := RenderIssueBody(repoRoot, m.controlPolicy.forgeWorkflow.TemplateDir, req)
	if err != nil {
		return nil, err
	}
	if req.DryRun {
		return &ForgeWorkflowResult{
			Action:       "create_issue",
			Platform:     platform,
			Project:      project,
			DryRun:       true,
			RenderedBody: body,
		}, nil
	}

	title := strings.TrimSpace(req.Title)
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	ms := strings.TrimSpace(req.Milestone)
	if err := validateSafeSingleLineArg(ms, "milestone"); err != nil {
		return nil, err
	}
	var cleanLabels []string
	for _, lbl := range req.Labels {
		if t := strings.TrimSpace(lbl); t != "" {
			if err := validateSafeSingleLineArg(t, "label"); err != nil {
				return nil, err
			}
			cleanLabels = append(cleanLabels, t)
		}
	}

	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "create", "--title", title, "--body", body}
		if ms != "" {
			args = append(args, "--milestone", ms)
		}
		for _, lbl := range cleanLabels {
			args = append(args, "--label", lbl)
		}
	} else {
		cli = "tea"
		args = []string{"issues", "create", "--title", title, "--description", body}
		if ms != "" {
			args = append(args, "--milestone", ms)
		}
		if len(cleanLabels) > 0 {
			args = append(args, "--labels", strings.Join(cleanLabels, ","))
		}
	}

	res, err := m.RunControlCLI(ctx, project, resolvedDir, cli, args, 0)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s create_issue failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{
		Action:       "create_issue",
		Platform:     platform,
		Project:      project,
		RenderedBody: body,
		CLIOutput:    strings.TrimSpace(res.Output),
	}, nil
}

func (m *Manager) workflowCheckItem(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errors.New("check_item requires positive issue_number")
	}
	if req.ItemIndex <= 0 && strings.TrimSpace(req.ItemMatch) == "" {
		return nil, errors.New("check_item requires item_index (1-based) or item_match")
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
		return nil, fmt.Errorf("checkpoint not found in issue #%d (item_index=%d item_match=%q)", req.IssueNumber, req.ItemIndex, req.ItemMatch)
	}

	verifiedEvidence, resolvedSource, err := m.verifyCheckpointEvidence(ctx, project, repoRoot, resolvedDir, target.Kind, req.EvidenceID, req.Note, req.EvidenceSource)
	if err != nil {
		return nil, fmt.Errorf("cannot check [%s] item #%d without valid evidence: %w", target.Kind, target.Index, err)
	}

	updatedBody, _, err := ApplyCheckpointUpdate(body, target.Index, "", verifiedEvidence)
	if err != nil {
		return nil, err
	}

	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "edit", strconv.Itoa(req.IssueNumber), "--body", updatedBody}
	} else {
		cli = "tea"
		args = []string{"issues", "edit", strconv.Itoa(req.IssueNumber), "--description", updatedBody}
	}
	res, err := m.RunControlCLI(ctx, project, resolvedDir, cli, args, 0)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s check_item edit failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}

	if resolvedSource == EvidenceSourceControlPlane && verifiedEvidence != "" {
		m.recordVerifiedCheckpointEvidence(project, req.IssueNumber, target.Kind, verifiedEvidence)
	}

	gate := m.evaluateWorkflowGate(project, req.IssueNumber, updatedBody, m.controlPolicy.forgeWorkflow.RequireVerifiedEvidence)
	return &ForgeWorkflowResult{
		Action:           "check_item",
		Platform:         platform,
		Project:          project,
		IssueNumber:      req.IssueNumber,
		VerifiedEvidence: verifiedEvidence,
		EvidenceSource:   resolvedSource,
		Gate:             gate,
		CLIOutput:        strings.TrimSpace(res.Output),
	}, nil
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
			return "", "", fmt.Errorf("evidence_source=%q requires a non-empty note or evidence_id describing the external evidence for [%s]", EvidenceSourceExternal, kind)
		}
		return "external: " + summary, EvidenceSourceExternal, nil
	default:
		return "", "", fmt.Errorf("invalid evidence_source %q (must be %q or %q)", evidenceSource, EvidenceSourceControlPlane, EvidenceSourceExternal)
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
			return "", "", fmt.Errorf("no completed review_code task %q found for project %q (or pass evidence_source=%q with a traceable note/evidence_id)", evID, project, EvidenceSourceExternal)
		}
		return "", "", fmt.Errorf("no completed review_code (rev-*) record found for project %q; run review_code first (or pass evidence_source=%q with a traceable note/evidence_id)", project, EvidenceSourceExternal)

	case "test":
		// Require a real completed start_bg shell task for this project (excluding clone/devcontainer/subagent/review tasks).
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
			if t.Status == BGStatusCompleted && t.ExitCode == 0 {
				return t.ID + " [verified]", EvidenceSourceControlPlane, nil
			}
		}
		if evID != "" {
			return "", "", fmt.Errorf("no passing background test task %q found for project %q (or pass evidence_source=%q with a traceable note/evidence_id)", evID, project, EvidenceSourceExternal)
		}
		return "", "", fmt.Errorf("no passing background test task record found for project %q; run tests via start_bg first (or pass evidence_source=%q with a traceable note/evidence_id)", project, EvidenceSourceExternal)

	case "docs":
		// Link with #129 bilingual parity & top-link checks on staged/modified/HEAD docs.
		if err := security.ValidateRepoGitConfig(resolvedDir); err != nil {
			return "", "", err
		}
		cmdEnv := setEnvPairs(m.output.FilterEnv(os.Environ()), security.SafeGitEnvPairs())
		staged, err := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--cached", "--name-only", "-z"})
		if err != nil {
			return "", "", fmt.Errorf("inspect staged files for docs check: %w", err)
		}
		tmpPolicy := m.controlPolicy.gitCommitPolicy
		tmpPolicy.Enabled = true
		if len(staged) > 0 {
			if err := m.evaluateGitCommitPolicyWithOverride(ctx, repoRoot, resolvedDir, project, []string{"commit", "-m", "docs check"}, cmdEnv, tmpPolicy); err != nil {
				return "", "", err
			}
		} else {
			// When nothing is staged, still verify unstaged working-tree edits or HEAD commit doc parity.
			files, modErr := gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff", "--name-only", "-z"})
			if modErr != nil {
				return "", "", fmt.Errorf("inspect modified files for docs check: %w", modErr)
			}
			if len(files) == 0 {
				var headErr error
				files, headErr = gitNameOnlyList(ctx, repoRoot, resolvedDir, cmdEnv, []string{"diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "HEAD"})
				if headErr != nil {
					return "", "", fmt.Errorf("inspect HEAD files for docs check: %w", headErr)
				}
			}
			if len(files) > 0 {
				if err := checkBilingualDocsOnFiles(repoRoot, files, tmpPolicy, project); err != nil {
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
		// research / dev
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
		return "", "", fmt.Errorf("provide evidence_id or note to record traceable evidence for [%s]", kind)
	}
}

func (m *Manager) workflowVerifyGate(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errors.New("verify_gate requires positive issue_number")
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

func (m *Manager) workflowCreateRelease(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	notes, err := RenderBilingualReleaseNotes(req.Tag, req.Title, req.ZH, req.EN)
	if err != nil {
		return nil, err
	}
	if req.DryRun {
		return &ForgeWorkflowResult{
			Action:       "create_release",
			Platform:     platform,
			Project:      project,
			DryRun:       true,
			RenderedBody: notes,
		}, nil
	}

	tag := strings.TrimSpace(req.Tag)
	title := strings.TrimSpace(req.Title)
	tgt := strings.TrimSpace(req.Target)
	if err := validateSafeSingleLineArg(tag, "tag"); err != nil {
		return nil, err
	}
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	if err := validateSafeSingleLineArg(tgt, "target"); err != nil {
		return nil, err
	}
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"release", "create", tag, "--title", title, "--notes", notes}
		if req.Draft {
			args = append(args, "--draft")
		}
		if req.Prerelease {
			args = append(args, "--prerelease")
		}
		if tgt != "" {
			args = append(args, "--target", tgt)
		}
	} else {
		cli = "tea"
		args = []string{"releases", "create", "--tag", tag, "--title", title, "--note", notes}
		if req.Draft {
			args = append(args, "--draft")
		}
		if req.Prerelease {
			args = append(args, "--prerelease")
		}
		if tgt != "" {
			args = append(args, "--target", tgt)
		}
	}

	res, err := m.RunControlCLI(ctx, project, resolvedDir, cli, args, 0)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s create_release failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{
		Action:       "create_release",
		Platform:     platform,
		Project:      project,
		RenderedBody: notes,
		CLIOutput:    strings.TrimSpace(res.Output),
	}, nil
}

func (m *Manager) fetchIssueBody(ctx context.Context, project, resolvedDir, platform string, issueNumber int) (string, error) {
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "view", strconv.Itoa(issueNumber), "--json", "body"}
	} else {
		cli = "tea"
		args = []string{"issues", strconv.Itoa(issueNumber), "--output", "json"}
	}
	res, err := m.RunControlCLI(ctx, project, resolvedDir, cli, args, 0)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("fetch issue #%d via %s failed (exit %d): %s", issueNumber, cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	var payload struct {
		Body        string `json:"body"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Output)), &payload); err == nil {
		if payload.Body != "" {
			return payload.Body, nil
		}
		if payload.Description != "" {
			return payload.Description, nil
		}
	}
	return res.Output, nil
}

// evaluateForgePRGate intercepts `gh pr create|merge` and `tea pulls create|merge` when
// execution.control_cli.forge_workflow.pr_gate_enabled is true.
func (m *Manager) evaluateForgePRGate(ctx context.Context, repoRoot, resolvedDir, project, cli string, args []string, cmdEnv []string) error {
	wf := m.controlPolicy.forgeWorkflow
	if !wf.PRGateEnabled {
		return nil
	}
	if !isInternalForgeWorkflow(ctx) && isForgeAPISubcommand(cli, args) {
		return fmt.Errorf("forge workflow PR gate blocks raw `%s api` calls while pr_gate_enabled is true; use standard forge subcommands or forge_workflow instead", cli)
	}
	isPRMutate, subAction := detectPRCreateOrMerge(cli, args)
	if !isPRMutate {
		return nil
	}

	expectedHost, owner, repo, splitErr := splitHostOwnerRepo(project)
	expectedHost = strings.ToLower(expectedHost)
	expectedSlug := strings.ToLower(owner + "/" + repo)

	// Reject cross-host overrides via gh --hostname (or global -H before subcommand) and tea --login / -l.
	if cli == "gh" {
		hostFlags := extractAllFlagValuesFor(cli, subAction, args, "--hostname")
		// Also capture global -H before the first positional subcommand (after subcommand, -H is --head).
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if arg == "--" {
				break
			}
			if !strings.HasPrefix(arg, "-") {
				break // reached subcommand
			}
			if arg == "-H" && i+1 < len(args) {
				hostFlags = append(hostFlags, args[i+1])
				i++
			} else if strings.HasPrefix(arg, "-H=") {
				hostFlags = append(hostFlags, strings.TrimPrefix(arg, "-H="))
			} else if strings.HasPrefix(arg, "-H") && len(arg) > 2 {
				hostFlags = append(hostFlags, arg[2:])
			} else if !strings.Contains(arg, "=") && forgeFlagConsumesNextArgFor(cli, subAction, arg) {
				i++
			}
		}
		for _, rawHost := range hostFlags {
			h := strings.ToLower(strings.TrimSpace(rawHost))
			if h == "" {
				continue
			}
			if splitErr != nil || h != expectedHost {
				return fmt.Errorf("forge workflow PR gate blocked cross-host `%s %s --hostname %s`: run inside the target repository work_dir instead", cli, subAction, rawHost)
			}
		}
	} else if cli == "tea" {
		for _, rawLogin := range extractAllFlagValuesFor(cli, subAction, args, "--login", "-l") {
			l := strings.ToLower(strings.TrimSpace(rawLogin))
			if l == "" {
				continue
			}
			if splitErr != nil || !m.controlCredentials().GiteaLoginMatchesHost(l, expectedHost) {
				return fmt.Errorf("forge workflow PR gate blocked cross-host `%s %s --login %s`: run inside the target repository work_dir instead", cli, subAction, rawLogin)
			}
		}
	}

	// Reject cross-repository --repo / -R (and tea -r) overrides (checking EVERY occurrence so
	// duplicate flag shadowing like `-R org/demo -R other/repo` cannot bypass the gate).
	repoFlagNames := []string{"--repo", "-R"}
	if cli == "tea" {
		repoFlagNames = append(repoFlagNames, "-r")
	}
	if repoFlags := extractAllFlagValuesFor(cli, subAction, args, repoFlagNames...); len(repoFlags) > 0 {
		for _, rawFlag := range repoFlags {
			repoFlag := strings.TrimSpace(rawFlag)
			if repoFlag == "" {
				continue
			}
			normFlag := strings.TrimSuffix(strings.Trim(strings.ToLower(repoFlag), "/"), ".git")
			if splitErr != nil || strings.Contains(normFlag, "://") {
				return fmt.Errorf("forge workflow PR gate blocked cross-repository `%s %s --repo %s`: run inside the target repository work_dir instead", cli, subAction, repoFlag)
			}
			// Allow matching "<owner>/<repo>" or "<expectedHost>/<owner>/<repo>" only.
			parts := strings.Split(normFlag, "/")
			var flagHost, flagSlug string
			switch len(parts) {
			case 2:
				flagSlug = parts[0] + "/" + parts[1]
			case 3:
				flagHost = parts[0]
				flagSlug = parts[1] + "/" + parts[2]
			default:
				return fmt.Errorf("forge workflow PR gate blocked cross-repository `%s %s --repo %s`: run inside the target repository work_dir instead", cli, subAction, repoFlag)
			}
			if flagSlug != expectedSlug || (flagHost != "" && flagHost != expectedHost) {
				return fmt.Errorf("forge workflow PR gate blocked cross-repository `%s %s --repo %s`: run inside the target repository work_dir instead", cli, subAction, repoFlag)
			}
		}
	}

	// Check branch exemption (e.g. doc/* or hotfix/*).
	if len(wf.ExemptPrefixes) > 0 {
		if branch, err := gitCurrentBranch(ctx, repoRoot, resolvedDir, cmdEnv); err == nil {
			for _, prefix := range wf.ExemptPrefixes {
				if strings.HasPrefix(branch, prefix) {
					return nil
				}
			}
		}
	}

	// Extract PR body/title for Closes #N link.
	// Note: Only administrator-configured exempt_prefixes may bypass the PR gate;
	// untrusted PR body trailers are never trusted to self-exempt.
	bodyFlags := []string{"--body", "-b"}
	if cli == "tea" {
		bodyFlags = []string{"--description", "-d", "--body", "-b"}
	}
	bodyText := extractFlagValueFor(cli, subAction, args, bodyFlags...)

	issueNum := extractLinkedIssueNumber(bodyText)
	if issueNum == 0 {
		titleText := extractFlagValueFor(cli, subAction, args, "--title", "-t")
		issueNum = extractLinkedIssueNumber(titleText)
	}
	if issueNum == 0 {
		return fmt.Errorf("forge workflow PR gate blocked `%s %s`: PR must link an issue (e.g. 'Closes #<number>') or specify an exempt branch prefix", cli, subAction)
	}

	platform := ForgePlatformGitHub
	if cli == "tea" {
		platform = ForgePlatformGitea
	}
	body, err := m.fetchIssueBody(ctx, project, resolvedDir, platform, issueNum)
	if err != nil {
		return fmt.Errorf("forge workflow PR gate failed to inspect issue #%d: %w", issueNum, err)
	}
	gate := m.evaluateWorkflowGate(project, issueNum, body, wf.RequireVerifiedEvidence)
	if !gate.Passed {
		var reasons []string
		if len(gate.MissingItems) > 0 {
			reasons = append(reasons, "unchecked: "+strings.Join(gate.MissingItems, "; "))
		}
		if len(gate.MissingEvidence) > 0 {
			reasons = append(reasons, "missing evidence: "+strings.Join(gate.MissingEvidence, "; "))
		}
		return fmt.Errorf("forge workflow PR gate blocked `%s %s` for issue #%d: %s", cli, subAction, issueNum, strings.Join(reasons, " | "))
	}
	return nil
}

func forgeFlagConsumesNextArgFor(cli, subAction, arg string) bool {
	// Common long value-taking flags shared across gh and tea.
	switch arg {
	case "--repo", "--login", "--hostname", "--config",
		"--body", "--body-file", "--title", "--description",
		"--base", "--head", "--assignee", "--reviewer",
		"--label", "--milestone", "--project", "--template",
		"--output", "--match-head-commit", "--subject", "--author-email":
		return true
	}
	switch cli {
	case "gh":
		// Never treat gh boolean flags (-d/--draft/--delete-branch, -s/--squash) as value-taking,
		// and on `gh pr merge` (or unknown subAction) never treat -m (--merge) or -r (--rebase)
		// as value-taking so they cannot hide subsequent flags like -R or --body.
		switch arg {
		case "-R", "-b", "-F", "-t":
			return true
		case "-A":
			return subAction == "pr merge"
		case "-H":
			return subAction == "" || subAction == "pr create"
		case "-B", "-a", "-l", "-m", "-p", "-r", "-T":
			return subAction == "pr create"
		}
		return false
	case "tea":
		switch arg {
		case "-r", "-l", "-t", "-d", "-b", "-H", "-m", "-o", "-s":
			return true
		}
		return false
	default:
		switch arg {
		case "-R", "-l", "-b", "-F", "-t":
			return true
		}
		return false
	}
}

func detectPRCreateOrMerge(cli string, args []string) (bool, string) {
	if len(args) < 2 {
		return false, ""
	}
	var positionals []string
	afterDoubleDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !afterDoubleDash {
			if arg == "--" {
				afterDoubleDash = true
				continue
			}
			if arg == "--help" || arg == "-h" {
				return false, ""
			}
			if strings.HasPrefix(arg, "-") {
				curSub := ""
				if len(positionals) >= 2 {
					curSub = strings.ToLower(strings.TrimSpace(positionals[0])) + " " + strings.ToLower(strings.TrimSpace(positionals[1]))
				}
				if !strings.Contains(arg, "=") && forgeFlagConsumesNextArgFor(cli, curSub, arg) {
					i++ // skip the value of this flag so values like `--body -h` cannot spoof help
				}
				continue
			}
		}
		positionals = append(positionals, arg)
	}
	if len(positionals) < 2 {
		return false, ""
	}
	first := strings.ToLower(strings.TrimSpace(positionals[0]))
	second := strings.ToLower(strings.TrimSpace(positionals[1]))
	if cli == "gh" && first == "pr" && (second == "create" || second == "merge") {
		return true, "pr " + second
	}
	if cli == "tea" && (first == "pulls" || first == "pr") && (second == "create" || second == "merge") {
		return true, first + " " + second
	}
	return false, ""
}

// extractAllFlagValues returns every value supplied for any of names in args (respecting
// `--`, `=`, compact short flags like `-Rother/repo`, and skipping unrelated flag values).
func extractAllFlagValuesFor(cli, subAction string, args []string, names ...string) []string {
	var values []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		matched := false
		for _, name := range names {
			if arg == name && i+1 < len(args) {
				values = append(values, args[i+1])
				i++
				matched = true
				break
			}
			if strings.HasPrefix(arg, name+"=") {
				values = append(values, strings.TrimPrefix(arg, name+"="))
				matched = true
				break
			}
			// Support compact short flags such as `-Rother/repo` or `-bCloses #42`.
			if len(name) == 2 && strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "--") &&
				strings.HasPrefix(arg, name) && len(arg) > 2 {
				values = append(values, strings.TrimPrefix(arg, name))
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		// Skip the value of unrelated value-taking flags so e.g. `--title -R` is not misparsed.
		if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") && forgeFlagConsumesNextArgFor(cli, subAction, arg) {
			i++
		}
	}
	return values
}

// extractFlagValueFor returns the last effective value for any of names (matching pflag/cobra
// last-wins semantics so duplicate flags like `--body "Closes #42" --body "no link"` cannot spoof).
func extractFlagValueFor(cli, subAction string, args []string, names ...string) string {
	vals := extractAllFlagValuesFor(cli, subAction, args, names...)
	if len(vals) == 0 {
		return ""
	}
	return vals[len(vals)-1]
}

func extractLinkedIssueNumber(text string) int {
	m := issueLinkRe.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func (m *Manager) evaluateGitCommitPolicyWithOverride(ctx context.Context, repoRoot, resolvedDir, project string, args []string, cmdEnv []string, policy GitCommitPolicy) error {
	saved := m.controlPolicy.gitCommitPolicy
	orig := m.controlPolicy
	cloned := *orig
	cloned.gitCommitPolicy = policy
	// Evaluate using a temporary copy without mutating m.controlPolicy (race-free!).
	_ = saved
	return evaluateGitCommitPolicyStatic(ctx, repoRoot, resolvedDir, project, args, cmdEnv, cloned.gitCommitPolicy)
}

func isForgeAPISubcommand(cli string, args []string) bool {
	if cli != "gh" && cli != "tea" {
		return false
	}
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") && forgeFlagConsumesNextArgFor(cli, "", arg) {
				i++
			}
			continue
		}
		return strings.EqualFold(arg, "api")
	}
	return false
}

type internalForgeWorkflowContextKey struct{}

func withInternalForgeWorkflow(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalForgeWorkflowContextKey{}, true)
}

func isInternalForgeWorkflow(ctx context.Context) bool {
	ok, _ := ctx.Value(internalForgeWorkflowContextKey{}).(bool)
	return ok
}

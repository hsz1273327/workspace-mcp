package task

import (
	"fmt"
	"io"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// RenderIssueBody validates structured fields and renders the standardized issue Markdown,
// honoring an optional repo-local template under <template_dir>/issue.md (read via os.OpenRoot).
func RenderIssueBody(repoRoot, templateDir string, req ForgeWorkflowRequest) (string, error) {
	if strings.TrimSpace(req.Title) == "" {
		return "", errcode.New(errcode.InvalidParams, "create_issue requires non-empty title")
	}
	if strings.TrimSpace(req.Background) == "" {
		return "", errcode.New(errcode.InvalidParams, "create_issue requires non-empty background")
	}
	if strings.TrimSpace(req.Scope) == "" {
		return "", errcode.New(errcode.InvalidParams, "create_issue requires non-empty scope")
	}
	//Why: Reject checkpoint-like lines, checkpoint section headings, or checkpoint markers
	// inside free-form narrative fields so callers cannot forge pre-checked items via create_issue.
	if hasCheckpointInjection(req.Background) {
		return "", errcode.New(errcode.PolicyBlocked, "create_issue background cannot contain checkpoint lines, checkpoint headings, or checkpoint markers")
	}
	if hasCheckpointInjection(req.Scope) {
		return "", errcode.New(errcode.PolicyBlocked, "create_issue scope cannot contain checkpoint lines, checkpoint headings, or checkpoint markers")
	}
	if hasCheckpointInjection(req.Invariants) {
		return "", errcode.New(errcode.PolicyBlocked, "create_issue invariants cannot contain checkpoint lines, checkpoint headings, or checkpoint markers")
	}
	if len(req.Checkpoints) == 0 {
		return "", errcode.New(errcode.InvalidParams, "create_issue requires at least one structured checkpoint")
	}

	var cpLines []string
	for i, cp := range req.Checkpoints {
		kind := strings.ToLower(strings.TrimSpace(cp.Kind))
		if _, ok := validCheckpointKinds[kind]; !ok {
			return "", errcode.Newf(errcode.InvalidParams, "checkpoint %d has invalid kind %q (must be research, dev, test, docs, review, or signoff)", i+1, cp.Kind)
		}
		text := strings.TrimSpace(cp.Text)
		if text == "" {
			return "", errcode.Newf(errcode.InvalidParams, "checkpoint %d text cannot be empty", i+1)
		}
		if strings.ContainsAny(cp.Text, "\r\n\x00") {
			return "", errcode.Newf(errcode.InvalidParams, "checkpoint %d text must be a single line without CR/LF/NUL characters", i+1)
		}
		cpLines = append(cpLines, fmt.Sprintf("- [ ] [%s] %s", kind, text))
	}
	checkpointsBlock := checkpointSectionStartMarker + "\n" + strings.Join(cpLines, "\n") + "\n" + checkpointSectionEndMarker
	invariants := strings.TrimSpace(req.Invariants)
	if invariants == "" {
		invariants = "- Follow workspace-mcp security boundaries and bilingual documentation alignment."
	}

	var rendered string
	if tpl := loadRepoIssueTemplate(repoRoot, templateDir); tpl != "" {
		//Why: Validate repo-local templates fail-closed so a malicious template cannot inject
		// pre-checked items or drop structured checkpoints by omitting {{checkpoints}}.
		for _, rawLine := range strings.Split(tpl, "\n") {
			trimmed := strings.TrimSpace(rawLine)
			if strings.Contains(trimmed, "workspace-mcp:checkpoints:") || checkpointLineRe.MatchString(trimmed) {
				return "", errcode.New(errcode.PolicyBlocked, "repo issue template cannot contain pre-defined checkpoint lines or checkpoint markers")
			}
		}
		hasPlaceholder := strings.Contains(tpl, "{{checkpoints}}")
		if !hasPlaceholder {
			for _, rawLine := range strings.Split(tpl, "\n") {
				if isCheckpointSectionHeading(strings.TrimSpace(rawLine)) {
					return "", errcode.New(errcode.PolicyBlocked, "repo issue template defines a checkpoint heading without the {{checkpoints}} placeholder")
				}
			}
		}
		repl := strings.NewReplacer(
			"{{title}}", strings.TrimSpace(req.Title),
			"{{background}}", strings.TrimSpace(req.Background),
			"{{scope}}", strings.TrimSpace(req.Scope),
			"{{invariants}}", invariants,
			"{{checkpoints}}", checkpointsBlock,
		)
		rendered = repl.Replace(tpl)
		if !hasPlaceholder {
			rendered = strings.TrimRight(rendered, "\n") + "\n\n## 检查点 / Checkpoints\n\n" + checkpointsBlock + "\n"
		}
	} else {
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
		rendered = b.String()
	}

	//Why: Post-render round-trip verification guarantees that the rendered issue body parses
	// to the exact structured unchecked checkpoints with zero stray checkpoint lines.
	if hasStrayCheckpointLines(rendered) {
		return "", errcode.New(errcode.PolicyBlocked, "rendered issue body contains stray checkpoint lines outside the bounded checkpoint section")
	}
	parsed := ParseIssueCheckpoints(rendered)
	if len(parsed) != len(req.Checkpoints) {
		return "", errcode.Newf(errcode.PolicyBlocked, "rendered issue body checkpoint count mismatch: got %d, want %d", len(parsed), len(req.Checkpoints))
	}
	for i, cp := range req.Checkpoints {
		if parsed[i].Checked || parsed[i].Evidence != "" ||
			parsed[i].Kind != strings.ToLower(strings.TrimSpace(cp.Kind)) ||
			parsed[i].Text != strings.TrimSpace(cp.Text) {
			return "", errcode.Newf(errcode.PolicyBlocked, "rendered issue body checkpoint #%d does not match structured input", i+1)
		}
	}
	return rendered, nil
}

func loadRepoIssueTemplate(repoRoot, templateDir string) string {
	if strings.TrimSpace(repoRoot) == "" {
		return ""
	}
	dir := strings.TrimSpace(templateDir)
	if dir == "" {
		dir = defaultWorkflowTemplateDir
	}
	if strings.ContainsAny(dir, "\r\n\x00\\") {
		return ""
	}
	dir = strings.Trim(dir, "/")
	if dir == "" {
		return ""
	}
	segs := strings.Split(dir, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return ""
		}
	}
	safeRoot, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return ""
	}
	defer func() { _ = safeRoot.Close() }()

	//Why: Open through SafeRoot with RejectSymlinks, DenyGitMetadata, and RegularOnly so
	// in-root symlinks, non-regular files, FIFOs, or .git/config hardlinks cannot
	// leak git credentials or stall the control plane.
	rel := strings.Join(append(append([]string(nil), segs...), "issue.md"), "/")
	f, err := security.OpenReadOnlyInRoot(safeRoot, rel, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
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
		return "", errcode.Newf(errcode.InvalidParams, "invalid release tag %q (expected semver tag like v0.5.0)", tag)
	}
	if strings.TrimSpace(title) == "" {
		return "", errcode.New(errcode.InvalidParams, "create_release requires non-empty title")
	}
	if zh == nil || !hasAnyReleaseItem(zh) {
		return "", errcode.New(errcode.InvalidParams, "create_release requires non-empty Chinese (zh) release notes")
	}
	if en == nil || !hasAnyReleaseItem(en) {
		return "", errcode.New(errcode.InvalidParams, "create_release requires non-empty English (en) release notes")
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

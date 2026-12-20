package task

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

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

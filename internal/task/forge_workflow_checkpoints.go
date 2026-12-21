package task

import (
	"regexp"
	"strings"
)

const (
	checkpointSectionStartMarker = "<!-- workspace-mcp:checkpoints:start -->"
	checkpointSectionEndMarker   = "<!-- workspace-mcp:checkpoints:end -->"
)

var (
	markdownHeadingRe   = regexp.MustCompile(`^#{1,6}\s+`)
	recognizedTestCmdRe = regexp.MustCompile(`(?i)(?:^|[\s;&|()])(?:go\s+(?:test|vet)|golangci-lint|staticcheck|govulncheck|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|check|lint|typecheck|verify)|vitest|jest|mocha|playwright|cypress|tsc|pytest|unittest|tox|nox|ruff|mypy|flake8|pylint|cargo\s+(?:test|check|clippy|nextest)|(?:mvn|mvnw|gradle|gradlew)\s+[^\n;|&]*(?:test|check|verify)|ctest|(?:make|just|task)\s+[^\n;|&]*(?:test|check|lint|verify)|rspec|phpunit|mix\s+test|(?:dart|flutter|swift|dotnet)\s+test|godot[^\n;|&]*(?:--test|gut|gdunit)|(?:\./|/)[^\s;&|()]*(?:test|check|verify)[^\s;&|()]*)(?:$|[\s;&|()])`)
)

func isCheckpointSectionHeading(trimmed string) bool {
	if !markdownHeadingRe.MatchString(trimmed) {
		return false
	}
	title := strings.TrimSpace(markdownHeadingRe.ReplaceAllString(trimmed, ""))
	title = strings.ToLower(strings.TrimRight(title, "# "))
	switch title {
	case "检查点 / checkpoints", "checkpoints", "检查点":
		return true
	default:
		return false
	}
}

// hasCheckpointInjection reports whether untrusted issue text (such as Background,
// Scope, Invariants, or a repo template) contains standardized checkpoint lines,
// checkpoint section headings, or checkpoint delimiter markers.
func hasCheckpointInjection(text string) bool {
	for _, rawLine := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "workspace-mcp:checkpoints:") {
			return true
		}
		if isCheckpointSectionHeading(trimmed) {
			return true
		}
		if checkpointLineRe.MatchString(trimmed) {
			return true
		}
	}
	return false
}

// locateCheckpointSectionLines returns the half-open line range [start, end) within
// lines where standardized checkpoints are permitted to live.
// Why: Restricting parsing to an explicitly bounded section prevents forged `- [x]`
// lines embedded in Background/Scope/Invariants or arbitrary prose from satisfying
// PR merge gates.
func locateCheckpointSectionLines(lines []string) (int, int, bool) {
	startMarkerIdx, endMarkerIdx := -1, -1
	startMarkers, endMarkers := 0, 0
	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		switch trimmed {
		case checkpointSectionStartMarker:
			startMarkers++
			startMarkerIdx = i
		case checkpointSectionEndMarker:
			endMarkers++
			endMarkerIdx = i
		}
	}
	if startMarkers > 0 || endMarkers > 0 {
		if startMarkers == 1 && endMarkers == 1 && startMarkerIdx < endMarkerIdx {
			return startMarkerIdx + 1, endMarkerIdx, true
		}
		// Malformed or duplicated markers fail closed.
		return 0, 0, true
	}

	headingIdx := -1
	headingCount := 0
	hasAnyHeading := false
	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if markdownHeadingRe.MatchString(trimmed) {
			hasAnyHeading = true
			if isCheckpointSectionHeading(trimmed) {
				headingCount++
				headingIdx = i
			}
		}
	}
	if headingCount > 1 {
		// Duplicate checkpoint headings fail closed so injected sections cannot spoof items.
		return 0, 0, true
	}
	if headingCount == 1 {
		end := len(lines)
		for i := headingIdx + 1; i < len(lines); i++ {
			if markdownHeadingRe.MatchString(strings.TrimSpace(lines[i])) {
				end = i
				break
			}
		}
		return headingIdx + 1, end, true
	}
	if hasAnyHeading {
		// Body has Markdown sections but no checkpoint section: fail closed.
		return 0, 0, true
	}
	// Bare checkpoint snippet with no Markdown headings at all.
	return 0, len(lines), false
}

func hasStrayCheckpointLines(body string) bool {
	lines := strings.Split(body, "\n")
	start, end, _ := locateCheckpointSectionLines(lines)
	for i, rawLine := range lines {
		if i >= start && i < end {
			continue
		}
		if checkpointLineRe.MatchString(strings.TrimSpace(rawLine)) {
			return true
		}
	}
	return false
}

func checkpointsEqual(a, b []WorkflowCheckpointState) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind ||
			a[i].Checked != b[i].Checked ||
			a[i].Text != b[i].Text ||
			a[i].Evidence != b[i].Evidence ||
			a[i].EvidenceSource != b[i].EvidenceSource {
			return false
		}
	}
	return true
}

// isRecognizedTestCommand checks whether a completed start_bg shell command actually
// invokes a recognized test, lint, vet, or verification runner rather than a trivial
// no-op command like "echo ok".
func isRecognizedTestCommand(command string) bool {
	return recognizedTestCmdRe.MatchString(strings.TrimSpace(command))
}

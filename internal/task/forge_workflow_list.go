package task

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func normalizeWorkflowListState(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "open", nil
	}
	switch s {
	case "open", "closed", "all":
		return s, nil
	default:
		return "", fmt.Errorf("invalid state %q (must be open, closed, or all)", raw)
	}
}

func normalizeWorkflowListLimit(limit int) (int, error) {
	if limit < 0 {
		return 0, fmt.Errorf("invalid limit %d (must be non-negative)", limit)
	}
	if limit == 0 {
		return defaultWorkflowListLimit, nil
	}
	if limit > maxWorkflowListLimit {
		return maxWorkflowListLimit, nil
	}
	return limit, nil
}

func (m *Manager) workflowListMilestones(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	state, err := normalizeWorkflowListState(req.State)
	if err != nil {
		return nil, err
	}
	limit, err := normalizeWorkflowListLimit(req.Limit)
	if err != nil {
		return nil, err
	}

	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		owner, repo, err := splitOwnerRepo(project)
		if err != nil {
			return nil, err
		}
		cli = "gh"
		q := url.Values{}
		q.Set("state", state)
		q.Set("per_page", strconv.Itoa(limit))
		args = []string{"api", fmt.Sprintf("repos/%s/%s/milestones?%s", url.PathEscape(owner), url.PathEscape(repo), q.Encode())}
	} else {
		cli = "tea"
		args = []string{
			"milestones", "list",
			"--state", state,
			"--limit", strconv.Itoa(limit),
			"--fields", "id,title,state,items_open,items_closed,duedate,description",
			"--output", "json",
		}
	}

	res, err := m.RunControlCLI(ctx, project, resolvedDir, cli, args, 0)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s list_milestones failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}

	fullOutput, err := readCompleteSyncOutput(res)
	if err != nil {
		return nil, fmt.Errorf("%s list_milestones: %w", cli, err)
	}

	items, err := parseForgeMilestonesJSON(fullOutput)
	if err != nil {
		return nil, fmt.Errorf("parse %s list_milestones output: %w", cli, err)
	}
	return &ForgeWorkflowResult{
		Action:     "list_milestones",
		Platform:   platform,
		Project:    project,
		Milestones: &items,
	}, nil
}

func (m *Manager) workflowListIssues(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	state, err := normalizeWorkflowListState(req.State)
	if err != nil {
		return nil, err
	}
	limit, err := normalizeWorkflowListLimit(req.Limit)
	if err != nil {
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
		owner, repo, err := splitOwnerRepo(project)
		if err != nil {
			return nil, err
		}
		cli = "gh"
		args = []string{
			"issue", "list",
			"--repo", owner + "/" + repo,
			"--state", state,
			"--limit", strconv.Itoa(limit),
			"--json", "number,title,state,milestone,labels,url",
		}
		if ms != "" {
			args = append(args, "--milestone", ms)
		}
		for _, lbl := range cleanLabels {
			args = append(args, "--label", lbl)
		}
	} else {
		cli = "tea"
		args = []string{
			"issues", "list",
			"--state", state,
			"--kind", "issues",
			"--limit", strconv.Itoa(limit),
			"--fields", "index,title,state,milestone,labels,url",
			"--output", "json",
		}
		if ms != "" {
			if strings.ContainsRune(ms, ',') {
				return nil, fmt.Errorf("gitea milestone %q cannot contain commas", ms)
			}
			args = append(args, "--milestones", ms)
		}
		if len(cleanLabels) > 0 {
			for _, lbl := range cleanLabels {
				if strings.ContainsRune(lbl, ',') {
					return nil, fmt.Errorf("gitea label %q cannot contain commas", lbl)
				}
			}
			args = append(args, "--labels", strings.Join(cleanLabels, ","))
		}
	}

	res, err := m.RunControlCLI(ctx, project, resolvedDir, cli, args, 0)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s list_issues failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}

	fullOutput, err := readCompleteSyncOutput(res)
	if err != nil {
		return nil, fmt.Errorf("%s list_issues: %w", cli, err)
	}

	items, err := parseForgeIssuesJSON(fullOutput)
	if err != nil {
		return nil, fmt.Errorf("parse %s list_issues output: %w", cli, err)
	}
	return &ForgeWorkflowResult{
		Action:   "list_issues",
		Platform: platform,
		Project:  project,
		Issues:   &items,
	}, nil
}

// unmarshalForgeJSONArray decodes a JSON array from combined CLI output, tolerating
// benign non-JSON warning lines emitted on stderr before or after the JSON payload
// while rejecting non-array JSON payloads (such as error objects containing nested arrays).
func unmarshalForgeJSONArray(raw string) ([]map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var rows []map[string]any
	firstErr := json.Unmarshal([]byte(trimmed), &rows)
	if firstErr == nil {
		return rows, nil
	}
	// If the entire trimmed payload is valid JSON of another type (e.g. a JSON object
	// containing a nested array), fail instead of extracting the nested array as rows.
	if json.Valid([]byte(trimmed)) {
		return nil, firstErr
	}
	// Scan line starts for a standalone JSON value so bracketed warning lines
	// (e.g. "[warn] ...") before or after the payload do not break array parsing,
	// and an object payload preceded by warnings is rejected rather than misparsed.
	offset := 0
	for offset < len(trimmed) {
		lineEnd := strings.IndexByte(trimmed[offset:], '\n')
		var line string
		var nextOffset int
		if lineEnd < 0 {
			line = trimmed[offset:]
			nextOffset = len(trimmed)
		} else {
			line = trimmed[offset : offset+lineEnd]
			nextOffset = offset + lineEnd + 1
		}
		leadingWS := len(line) - len(strings.TrimLeft(line, " \t\r"))
		if leadingWS < len(line) {
			switch line[leadingWS] {
			case '{':
				tail := trimmed[offset+leadingWS:]
				dec := json.NewDecoder(strings.NewReader(tail))
				var obj map[string]any
				if err := dec.Decode(&obj); err == nil && jsonDecoderEndsOnLineBoundary(tail, dec.InputOffset()) {
					return nil, firstErr
				}
			case '[':
				tail := trimmed[offset+leadingWS:]
				dec := json.NewDecoder(strings.NewReader(tail))
				var candidate []map[string]any
				if err := dec.Decode(&candidate); err == nil && jsonDecoderEndsOnLineBoundary(tail, dec.InputOffset()) {
					return candidate, nil
				}
			}
		}
		offset = nextOffset
	}
	return nil, firstErr
}

// jsonDecoderEndsOnLineBoundary checks that a streaming json.Decoder value ended at
// EOF or before a newline (ignoring horizontal whitespace), preventing same-line
// trailing garbage such as "[]garbage" from being silently accepted.
func jsonDecoderEndsOnLineBoundary(tail string, consumed int64) bool {
	if consumed < 0 || consumed > int64(len(tail)) {
		return false
	}
	rest := tail[consumed:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case ' ', '\t', '\r':
			continue
		case '\n':
			return true
		default:
			return false
		}
	}
	return true
}

func parseForgeMilestonesJSON(raw string) ([]ForgeMilestoneItem, error) {
	rows, err := unmarshalForgeJSONArray(raw)
	if err != nil {
		return nil, err
	}
	items := make([]ForgeMilestoneItem, 0, len(rows))
	for _, row := range rows {
		item := ForgeMilestoneItem{
			Number:       jsonIntField(row, "number", "id"),
			Title:        jsonStringField(row, "title"),
			State:        strings.ToLower(jsonStringField(row, "state")),
			DueOn:        jsonStringField(row, "due_on", "duedate"),
			OpenIssues:   jsonIntField(row, "open_issues", "items_open"),
			ClosedIssues: jsonIntField(row, "closed_issues", "items_closed"),
			Description:  jsonStringField(row, "description"),
		}
		items = append(items, item)
	}
	return items, nil
}

func parseForgeIssuesJSON(raw string) ([]ForgeIssueItem, error) {
	rows, err := unmarshalForgeJSONArray(raw)
	if err != nil {
		return nil, err
	}
	items := make([]ForgeIssueItem, 0, len(rows))
	for _, row := range rows {
		item := ForgeIssueItem{
			Number:    jsonIntField(row, "number", "index"),
			Title:     jsonStringField(row, "title"),
			State:     strings.ToLower(jsonStringField(row, "state")),
			Milestone: jsonMilestoneField(row["milestone"]),
			Labels:    jsonLabelsField(row["labels"]),
			URL:       jsonStringField(row, "url"),
		}
		items = append(items, item)
	}
	return items, nil
}

func jsonStringField(row map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := row[k]
		if !ok || v == nil {
			continue
		}
		if s, ok := v.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func jsonIntField(row map[string]any, keys ...string) int {
	for _, k := range keys {
		v, ok := row[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case float64:
			return int(x)
		case int:
			return x
		case string:
			s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(x), "#"))
			if n, err := strconv.Atoi(s); err == nil {
				return n
			}
		}
	}
	return 0
}

func jsonMilestoneField(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return jsonStringField(x, "title", "name")
	default:
		return ""
	}
}

func jsonLabelsField(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, elem := range x {
			switch e := elem.(type) {
			case string:
				if t := strings.TrimSpace(e); t != "" {
					out = append(out, t)
				}
			case map[string]any:
				if name := jsonStringField(e, "name", "title"); name != "" {
					out = append(out, name)
				}
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		parts := strings.Split(x, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	default:
		return nil
	}
}

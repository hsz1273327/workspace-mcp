package mcpbridge

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// MaxDirectDescriptionRunes caps non-compact direct-mode tool descriptions to bound tools/list size.
	MaxDirectDescriptionRunes = 4096
	// MaxDirectCompactRunes caps direct-mode tool descriptions when compact_descriptions=true.
	MaxDirectCompactRunes = 200
	// MaxActionSummaryRunes caps per-action summary strings in describe output.
	MaxActionSummaryRunes = 200
	// MaxActionCompactLineRunes caps each per-action signature line when compact_descriptions=true.
	MaxActionCompactLineRunes = 160
	// MaxAggregateDescriptionBytes caps the total byte length of an action-mode aggregate description.
	MaxAggregateDescriptionBytes = 4 * 1024

	describeGuidanceFooter = `Use action="describe" (optionally with target_action) for full documentation and input schemas.`
)

// FormatDirectDescription returns a bounded trimmed description (capped at
// MaxDirectDescriptionRunes) or a compact first-paragraph summary when compact is true.
func FormatDirectDescription(desc string, compact bool) string {
	trimmed := strings.TrimSpace(desc)
	if !compact {
		return truncateRunes(trimmed, MaxDirectDescriptionRunes)
	}
	return firstParagraphSummary(trimmed, MaxDirectCompactRunes)
}

// FormatActionSummary returns a bounded first-paragraph summary for one action.
func FormatActionSummary(desc string) string {
	return firstParagraphSummary(strings.TrimSpace(desc), MaxActionSummaryRunes)
}

// FormatActionServerDescription builds the bounded aggregate description for an
// action-mode MCP server, respecting compact_descriptions and the 4 KiB byte cap.
func FormatActionServerDescription(srv DiscoveredServer) string {
	header := fmt.Sprintf("MCP server %q actions.", srv.Name)
	lines := make([]string, 0, len(srv.Actions))
	for _, act := range srv.Actions {
		if srv.CompactDescriptions {
			lines = append(lines, formatCompactActionLine(act))
		} else {
			lines = append(lines, formatStandardActionLine(act))
		}
	}

	body := strings.Join(lines, "\n")
	full := assembleAggregateDescription(header, body, describeGuidanceFooter)
	if len(full) <= MaxAggregateDescriptionBytes {
		return full
	}

	overhead := len(header) + len("\n") + len("...\n") + len(describeGuidanceFooter)
	bodyBudget := MaxAggregateDescriptionBytes - overhead
	if bodyBudget <= 0 {
		return truncateUTF8Bytes(header+"\n"+describeGuidanceFooter, MaxAggregateDescriptionBytes)
	}
	truncatedBody := strings.TrimRight(truncateUTF8Bytes(body, bodyBudget), "\n ")
	return header + "\n" + truncatedBody + "...\n" + describeGuidanceFooter
}

func assembleAggregateDescription(header, body, footer string) string {
	if body == "" {
		return header + "\n" + footer
	}
	return header + "\n" + body + "\n" + footer
}

func formatStandardActionLine(act DiscoveredTool) string {
	summary := FormatActionSummary(act.Description)
	if summary == "" {
		return "- " + act.RemoteName
	}
	return "- " + act.RemoteName + ": " + summary
}

func formatCompactActionLine(act DiscoveredTool) string {
	sig := act.RemoteName + "(" + extractParamSignature(act.NormalizedInputSchema) + ")"
	summary := firstParagraphSummary(strings.TrimSpace(act.Description), MaxActionCompactLineRunes)
	line := sig
	if summary != "" {
		line += " - " + summary
	}
	return truncateRunes(line, MaxActionCompactLineRunes)
}

func extractParamSignature(rawSchema json.RawMessage) string {
	if len(rawSchema) == 0 {
		return ""
	}
	var doc struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(rawSchema, &doc); err != nil || len(doc.Properties) == 0 {
		return ""
	}
	reqSet := make(map[string]struct{}, len(doc.Required))
	for _, r := range doc.Required {
		reqSet[r] = struct{}{}
	}
	var reqNames, optNames []string
	for name := range doc.Properties {
		if _, ok := reqSet[name]; ok {
			reqNames = append(reqNames, name)
		} else {
			optNames = append(optNames, name+"?")
		}
	}
	sort.Strings(reqNames)
	sort.Strings(optNames)
	params := append(reqNames, optNames...)
	return strings.Join(params, ", ")
}

func firstParagraphSummary(desc string, maxRunes int) string {
	if desc == "" {
		return ""
	}
	normalized := strings.ReplaceAll(desc, "\r\n", "\n")
	paragraphs := strings.Split(normalized, "\n\n")
	var first string
	for _, p := range paragraphs {
		collapsed := strings.Join(strings.Fields(p), " ")
		if collapsed != "" {
			first = collapsed
			break
		}
	}
	return truncateRunes(first, maxRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string([]rune(s)[:maxRunes])
	}
	runes := []rune(s)
	return strings.TrimRight(string(runes[:maxRunes-3]), " ") + "..."
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

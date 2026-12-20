package subagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// PiDriver implements AgentDriver for the sideloaded `pi` coding/review CLI.
type PiDriver struct {
	binary string
}

// NewPiDriver constructs a PiDriver targeting binary (defaulting to "pi").
func NewPiDriver(binary string) *PiDriver {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		bin = "pi"
	}
	return &PiDriver{binary: bin}
}

// Name returns the canonical driver name.
func (d *PiDriver) Name() string {
	return "pi"
}

// Binary returns the executable name or path for the `pi` CLI.
func (d *PiDriver) Binary() string {
	if d == nil || strings.TrimSpace(d.binary) == "" {
		return "pi"
	}
	return d.binary
}

// BuildArgs constructs the non-interactive `pi` flag list for req.
// Prompts are delivered over stdin (not argv) to avoid Linux MAX_ARG_STRLEN limits
// and prevent prompt text from appearing in process argument listings.
func (d *PiDriver) BuildArgs(req RunRequest, opts DriverBuildOptions) ([]string, error) {
	if strings.TrimSpace(req.Prompt) == "" {
		return nil, errors.New("subagent prompt cannot be empty")
	}
	if err := ValidateSessionID(req.SessionID); err != nil {
		return nil, err
	}

	args := []string{"--mode", "json"}

	var provider, model string
	switch req.Mode {
	case ModeReview:
		args = append(args, "--tools", ReadOnlyPiTools, "--no-session")
		provider = firstNonEmpty(req.Provider, opts.ReviewProvider, opts.DefaultProvider)
		model = firstNonEmpty(req.Model, opts.ReviewModel, opts.DefaultModel)
	case ModeDispatch:
		provider = firstNonEmpty(req.Provider, opts.DefaultProvider)
		model = firstNonEmpty(req.Model, opts.DefaultModel)
		sessionDir := strings.TrimSpace(opts.SessionDir)
		sessionID := strings.TrimSpace(req.SessionID)
		if sessionDir != "" {
			args = append(args, "--session-dir", sessionDir)
		}
		if sessionID != "" {
			if sessionDir == "" {
				return nil, errors.New("session_id requires subagent.session_dir to be configured")
			}
			args = append(args, "--session", sessionID)
		} else if sessionDir == "" {
			args = append(args, "--no-session")
		}
		if len(req.ExtraArgs) > 0 {
			args = append(args, req.ExtraArgs...)
		}
	default:
		return nil, fmt.Errorf("unsupported subagent run mode %q", req.Mode)
	}

	if provider != "" {
		if strings.HasPrefix(provider, "-") || strings.ContainsAny(provider, "\r\n\x00") {
			return nil, fmt.Errorf("invalid provider %q", provider)
		}
		args = append(args, "--provider", provider)
	}
	if model != "" {
		if strings.HasPrefix(model, "-") || strings.ContainsAny(model, "\r\n\x00") {
			return nil, fmt.Errorf("invalid model %q", model)
		}
		args = append(args, "--model", model)
	}

	return args, nil
}

// ParseOutput parses `pi --mode json` JSONL output into a ParsedOutput.
func (d *PiDriver) ParseOutput(raw []byte) ParsedOutput {
	return ParsePiJSONL(raw)
}

type piEventEnvelope struct {
	Type         string          `json:"type"`
	ID           string          `json:"id"`
	ToolName     string          `json:"toolName"`
	Error        string          `json:"error"`
	ErrorMessage string          `json:"errorMessage"`
	Message      json.RawMessage `json:"message"`
	Messages     json.RawMessage `json:"messages"`
}

type piMessage struct {
	Role         string          `json:"role"`
	Content      json.RawMessage `json:"content"`
	StopReason   string          `json:"stopReason"`
	ErrorMessage string          `json:"errorMessage"`
}

type piContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ParsePiJSONL parses LF-delimited JSONL output emitted by `pi --mode json`.
// When no valid JSONL events are present (for example on crash stderr or plain print output),
// FinalText falls back to the trimmed raw output so diagnostics are preserved.
func ParsePiJSONL(raw []byte) ParsedOutput {
	var out ParsedOutput
	if len(raw) == 0 {
		return out
	}

	lines := bytes.Split(raw, []byte{'\n'})
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue
		}
		var env piEventEnvelope
		if err := json.Unmarshal(trimmed, &env); err != nil || env.Type == "" {
			continue
		}
		out.EventCount++

		switch env.Type {
		case "session":
			if id := strings.TrimSpace(env.ID); id != "" {
				out.SessionID = id
			}
		case "tool_execution_start":
			if name := strings.TrimSpace(env.ToolName); name != "" {
				out.ToolCalls = append(out.ToolCalls, name)
			}
		case "message_end", "turn_end":
			if len(env.Message) > 0 {
				applyAssistantMessage(env.Message, &out)
			}
		case "agent_end":
			if len(env.Messages) > 0 {
				var msgs []json.RawMessage
				if err := json.Unmarshal(env.Messages, &msgs); err == nil {
					for i := len(msgs) - 1; i >= 0; i-- {
						if applyAssistantMessage(msgs[i], &out) {
							break
						}
					}
				}
			}
		case "error":
			if msg := strings.TrimSpace(env.ErrorMessage); msg != "" {
				out.ErrorMessage = msg
			} else if msg := strings.TrimSpace(env.Error); msg != "" {
				out.ErrorMessage = msg
			}
		}
	}

	if out.EventCount == 0 {
		out.FinalText = strings.TrimSpace(string(raw))
	}
	return out
}

func applyAssistantMessage(raw json.RawMessage, out *ParsedOutput) bool {
	var msg piMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(msg.Role), "assistant") {
		return false
	}
	if text := extractMessageText(msg.Content); text != "" {
		out.FinalText = text
	}
	if sr := strings.TrimSpace(msg.StopReason); sr != "" {
		out.StopReason = sr
	}
	if em := strings.TrimSpace(msg.ErrorMessage); em != "" {
		out.ErrorMessage = em
	}
	return true
}

func extractMessageText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if trimmed[0] == '[' {
		var blocks []piContentBlock
		if err := json.Unmarshal(trimmed, &blocks); err != nil {
			return ""
		}
		var parts []string
		for _, b := range blocks {
			if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
				parts = append(parts, b.Text)
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	}
	return ""
}

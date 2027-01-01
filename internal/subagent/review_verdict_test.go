package subagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestParseReviewVerdict_MultilineAndAntiSpoofing(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{
			name: "h2_heading_blank_line_backtick_request_changes",
			text: "## Findings\n- Bug in handler\n\n## Verdict\n\n`REQUEST_CHANGES`\n",
			want: "REQUEST_CHANGES",
		},
		{
			name: "h3_heading_colon_next_line_plain",
			text: "### Verdict:\nREQUEST_CHANGES\n",
			want: "REQUEST_CHANGES",
		},
		{
			name: "bold_label_next_line_approve",
			text: "**Verdict**\nAPPROVE\n",
			want: "APPROVE",
		},
		{
			name: "bold_label_colon_next_line_bold_comment_with_trailing_note",
			text: "**Verdict:**\n**COMMENT** — minor style notes\n",
			want: "COMMENT",
		},
		{
			name: "h2_heading_bullet_approve",
			text: "## Verdict\n- `APPROVE`\n",
			want: "APPROVE",
		},
		{
			name: "empty_verdict_heading_followed_by_findings_prose_does_not_spoof",
			text: "## Verdict\n\n## Findings\nWe should APPROVE this later.\n",
			want: "UNKNOWN",
		},
		{
			name: "verdict_heading_followed_by_sentence_does_not_grab_mid_sentence_token",
			text: "## Verdict\n\nThis looks fine overall, I would APPROVE it after tests.\n",
			want: "UNKNOWN",
		},
		{
			name: "conflicting_multiline_verdicts_fail_closed_incomplete",
			text: "## Verdict\n\nAPPROVE\n\n## Verdict\n\nREQUEST_CHANGES\n",
			want: "INCOMPLETE",
		},
		{
			name: "fenced_multiline_verdict_ignored",
			text: "```markdown\n## Verdict\n\nAPPROVE\n```\n",
			want: "UNKNOWN",
		},
		{
			name: "intro_only_abort_remains_unknown",
			text: "I'll inspect the diff and check the files in this module.\n",
			want: "UNKNOWN",
		},
		{
			name: "multiline_negated_prose_after_verdict_heading_rejected",
			text: "## Verdict\n\nAPPROVE is not warranted; see Findings.\n",
			want: "UNKNOWN",
		},
		{
			name: "single_line_negated_prose_after_verdict_rejected",
			text: "**Verdict**: APPROVE is premature\n",
			want: "UNKNOWN",
		},
		{
			name: "indented_spaces_code_block_verdict_ignored",
			text: "Example:\n\n    ## Verdict\n    APPROVE\n",
			want: "UNKNOWN",
		},
		{
			name: "indented_tab_code_block_verdict_ignored",
			text: "Example:\n\n\t**Verdict**: APPROVE\n",
			want: "UNKNOWN",
		},
		{
			name: "valid_verdict_with_trailing_rationale_mentioning_approve_and_comment",
			text: "**Verdict**: `REQUEST_CHANGES` — would approve once the comment is fixed\n",
			want: "REQUEST_CHANGES",
		},
		{
			name: "valid_approve_with_trailing_rationale_mentioning_comment_and_or",
			text: "**Verdict**: `APPROVE` — no comment or changes required\n",
			want: "APPROVE",
		},
		{
			name: "prompt_template_pipe_options_echo_rejected",
			text: "**Verdict**: `APPROVE` | `REQUEST_CHANGES` | `COMMENT`\n",
			want: "UNKNOWN",
		},
		{
			name: "prompt_template_comma_or_options_echo_rejected",
			text: "**Verdict**: APPROVE, REQUEST_CHANGES, or COMMENT\n",
			want: "UNKNOWN",
		},
		{
			name: "prompt_template_or_options_echo_rejected",
			text: "## Verdict\n\nAPPROVE or REQUEST_CHANGES\n",
			want: "UNKNOWN",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseReviewVerdict(tc.text); got != tc.want {
				t.Fatalf("ParseReviewVerdict(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}

func TestSanitizeMarkdownModuleName_StrictAllowlist(t *testing.T) {
	got := sanitizeMarkdownModuleName(`pkg/a\|b`)
	want := `pkg/a__b`
	if got != want {
		t.Fatalf("sanitizeMarkdownModuleName = %q, want %q", got, want)
	}
	if got2 := sanitizeMarkdownModuleName("pkg/`x`\n|y"); got2 != `pkg/_x_ _y` {
		t.Fatalf("sanitizeMarkdownModuleName(control/backtick) = %q, want %q", got2, `pkg/_x_ _y`)
	}
	// Go receiver symbols remain readable while markdown syntax chars are neutralized.
	if got3 := sanitizeMarkdownModuleName("(*Server).Handle"); got3 != "(*Server).Handle" {
		t.Fatalf("sanitizeMarkdownModuleName(symbol) = %q", got3)
	}
}

func TestSanitizeModuleDisplay_StripsUnicodeControlAndBidi(t *testing.T) {
	raw := "pkg/\u202eevil\u0085line\u2028sep\u2029para\nend"
	got := SanitizeModuleDisplay(raw)
	if got != "pkg/ evil line sep para end" {
		t.Fatalf("SanitizeModuleDisplay = %q, want %q", got, "pkg/ evil line sep para end")
	}
}

type fakeNetTimeoutError struct{}

func (fakeNetTimeoutError) Error() string   { return "dial tcp: i/o timeout" }
func (fakeNetTimeoutError) Timeout() bool   { return true }
func (fakeNetTimeoutError) Temporary() bool { return true }

func TestClassifyTransientReviewError(t *testing.T) {
	cases := []struct {
		name       string
		runErr     error
		errMsg     string
		stopReason string
		wantCat    string
		wantOK     bool
	}{
		{
			name:    "und_err_socket_in_stderr",
			errMsg:  "TypeError: fetch failed\n  [cause]: SocketError: other side closed (UND_ERR_SOCKET)",
			wantCat: "socket_closed",
			wantOK:  true,
		},
		{
			name:    "und_err_connect_timeout",
			errMsg:  "ConnectTimeoutError: Connect Timeout Error (UND_ERR_CONNECT_TIMEOUT)",
			wantCat: "connect_timeout",
			wantOK:  true,
		},
		{
			name:    "net_error_timeout",
			runErr:  fakeNetTimeoutError{},
			wantCat: "connect_timeout",
			wantOK:  true,
		},
		{
			name:    "upstream_interrupted",
			errMsg:  "upstream_interrupted while streaming response",
			wantCat: "upstream_interrupted",
			wantOK:  true,
		},
		{
			name:    "structured_json_rate_limit_error",
			errMsg:  `provider error: {"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`,
			wantCat: "rate_limit",
			wantOK:  true,
		},
		{
			name:    "structured_json_http_503",
			errMsg:  `{"status":503,"error":{"type":"server_error"}}`,
			wantCat: "upstream_unavailable",
			wantOK:  true,
		},
		{
			name:    "rate_limit_429",
			errMsg:  "HTTP 429 Too Many Requests",
			wantCat: "rate_limit",
			wantOK:  true,
		},
		{
			name:    "upstream_503",
			errMsg:  "status 503 Service Unavailable",
			wantCat: "upstream_unavailable",
			wantOK:  true,
		},
		{
			name:    "context_canceled_fail_closed",
			runErr:  context.Canceled,
			errMsg:  "UND_ERR_SOCKET",
			wantCat: "",
			wantOK:  false,
		},
		{
			name:    "context_deadline_fail_closed",
			runErr:  context.DeadlineExceeded,
			errMsg:  "Connect Timeout",
			wantCat: "",
			wantOK:  false,
		},
		{
			name:       "non_transient_auth_error",
			errMsg:     "401 Unauthorized: invalid API key",
			stopReason: "error",
			wantCat:    "",
			wantOK:     false,
		},
		{
			name:    "non_transient_generic_run_err",
			runErr:  errors.New("permission denied"),
			wantCat: "",
			wantOK:  false,
		},
		{
			name:    "non_transient_broad_prose_substrings_ignored",
			errMsg:  "failed to parse local rate limit / bad gateway / service unavailable config",
			wantCat: "",
			wantOK:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cat, ok := ClassifyTransientReviewError(tc.runErr, tc.errMsg, tc.stopReason)
			if ok != tc.wantOK || cat != tc.wantCat {
				t.Fatalf("ClassifyTransientReviewError = (%q, %v), want (%q, %v)", cat, ok, tc.wantCat, tc.wantOK)
			}
		})
	}
}

func TestEngineRun_ExitZeroStderrPreservedAndRedacted(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TEST_SUBAGENT_SECRET_325", "super-secret-token-325")

	fakePi := filepath.Join(tmp, "fake-pi.sh")
	script := "#!/bin/sh\ncat >/dev/null\necho \"SocketError: other side closed (UND_ERR_SOCKET) key=super-secret-token-325\" >&2\nexit 0\n"
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"SECRET", "TOKEN", "KEY"})
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         fakePi,
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		APIKeyEnvs:     []string{"TEST_SUBAGENT_SECRET_325"},
	}, tmp, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	res, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: tmp,
		Prompt:  "review",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("eng.Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d", res.ExitCode)
	}
	if !strings.Contains(res.ErrorMessage, "UND_ERR_SOCKET") {
		t.Fatalf("expected redacted stderr preserved in ErrorMessage on exit-0 empty output, got %q", res.ErrorMessage)
	}
	if strings.Contains(res.ErrorMessage, "super-secret-token-325") {
		t.Fatalf("expected secret redacted from ErrorMessage, got %q", res.ErrorMessage)
	}

	// Benign stderr on a clean exit-0 with StopReason=stop and FinalText must NOT pollute ErrorMessage.
	okPi := filepath.Join(tmp, "fake-pi-ok.sh")
	okScript := "#!/bin/sh\ncat >/dev/null\necho \"ExperimentalWarning: harmless node notice\" >&2\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"**Verdict**: `APPROVE`\"}],\"stopReason\":\"stop\"}}\\n'\n"
	if err := os.WriteFile(okPi, []byte(okScript), 0o755); err != nil {
		t.Fatal(err)
	}
	engOK, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         okPi,
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
	}, tmp, outProc)
	if err != nil {
		t.Fatalf("NewEngine(ok): %v", err)
	}
	resOK, err := engOK.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: tmp,
		Prompt:  "review",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("engOK.Run: %v", err)
	}
	if resOK.ErrorMessage != "" {
		t.Fatalf("expected benign stderr ignored on clean stop, got %q", resOK.ErrorMessage)
	}

	// Benign stderr on a clean exit-0 with StopReason=end_turn and FinalText must also NOT pollute ErrorMessage.
	endTurnPi := filepath.Join(tmp, "fake-pi-endturn.sh")
	endTurnScript := "#!/bin/sh\ncat >/dev/null\necho \"ExperimentalWarning: harmless node notice\" >&2\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"### Verdict\\\\nAPPROVE\"}],\"stopReason\":\"end_turn\"}}\\n'\n"
	if err := os.WriteFile(endTurnPi, []byte(endTurnScript), 0o755); err != nil {
		t.Fatal(err)
	}
	engEndTurn, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         endTurnPi,
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
	}, tmp, outProc)
	if err != nil {
		t.Fatalf("NewEngine(end_turn): %v", err)
	}
	resEndTurn, err := engEndTurn.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: tmp,
		Prompt:  "review",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("engEndTurn.Run: %v", err)
	}
	if resEndTurn.ErrorMessage != "" {
		t.Fatalf("expected benign stderr ignored on clean end_turn, got %q", resEndTurn.ErrorMessage)
	}
	if got := ParseReviewVerdict(resEndTurn.FinalText); got != "APPROVE" {
		t.Fatalf("ParseReviewVerdict(end_turn) = %q, want APPROVE", got)
	}

	// Abnormal stop_reason (e.g. "aborted") with stderr must preserve redacted stderr.
	abortedPi := filepath.Join(tmp, "fake-pi-aborted.sh")
	abortedScript := "#!/bin/sh\ncat >/dev/null\necho \"stream aborted (UND_ERR_SOCKET)\" >&2\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"partial\"}],\"stopReason\":\"aborted\"}}\\n'\n"
	if err := os.WriteFile(abortedPi, []byte(abortedScript), 0o755); err != nil {
		t.Fatal(err)
	}
	engAborted, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         abortedPi,
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
	}, tmp, outProc)
	if err != nil {
		t.Fatalf("NewEngine(aborted): %v", err)
	}
	resAborted, err := engAborted.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: tmp,
		Prompt:  "review",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("engAborted.Run: %v", err)
	}
	if !strings.Contains(resAborted.ErrorMessage, "UND_ERR_SOCKET") {
		t.Fatalf("expected stderr preserved on abnormal stop_reason=aborted, got %q", resAborted.ErrorMessage)
	}
}

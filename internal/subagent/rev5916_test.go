package subagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestEngineRedactParsedOutput_ClosesJSONEscapeBypass(t *testing.T) {
	secret := "sk-test_secret_5916"
	escaped := `sk-test\u005fsecret_5916`
	t.Setenv("TEST_REV5916_API_KEY", secret)

	outProc := security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY"})
	fakeBin := filepath.Join(t.TempDir(), "fake-pi")
	rawLine := `{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"key=` + escaped + `"}]}}` + "\n"
	script := "#!/bin/sh\nprintf '%s\\n' '" + strings.TrimSpace(rawLine) + "'\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-pi: %v", err)
	}
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		Binary:     fakeBin,
		APIKeyEnvs: []string{"TEST_REV5916_API_KEY"},
	}, t.TempDir(), outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	raw := []byte(rawLine)
	// RedactSecrets itself now scrubs JSON-escaped secrets in streaming and sync paths.
	redactedRaw := string(eng.RedactSecrets(raw))
	if strings.Contains(redactedRaw, secret) || strings.Contains(redactedRaw, escaped) {
		t.Fatalf("RedactSecrets leaked secret or escaped form: %q", redactedRaw)
	}

	summary := eng.FormatSummary(raw)
	if strings.Contains(summary, secret) || strings.Contains(summary, escaped) {
		t.Fatalf("FormatSummary leaked decoded secret: %s", summary)
	}

	// End-to-end Run with a fake script emitting the JSON-escaped secret on stdout.
	repo := t.TempDir()
	res, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repo,
		Prompt:  "test",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(res.FinalText, secret) || strings.Contains(res.FinalText, escaped) {
		t.Fatalf("Engine.Run FinalText leaked JSON-escaped secret: %q", res.FinalText)
	}
	if strings.Contains(res.RawOutput, secret) || strings.Contains(res.RawOutput, escaped) {
		t.Fatalf("Engine.Run RawOutput leaked secret or escaped form: %q", res.RawOutput)
	}
}

func TestEngineRedactSecrets_StderrTruncatedAndFormatPreserving(t *testing.T) {
	secret := "sk-test_secret_6046"
	escaped := `sk-test\u005fsecret_6046`
	t.Setenv("TEST_REV6046_API_KEY", secret)

	outProc := security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY"})
	fakeBin := filepath.Join(t.TempDir(), "fake-pi-stderr")
	script := "#!/bin/sh\nprintf '{\"err\":\"%s\"}\n' '" + escaped + "' >&2\nexit 2\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-pi-stderr: %v", err)
	}
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		Binary:     fakeBin,
		APIKeyEnvs: []string{"TEST_REV6046_API_KEY"},
	}, t.TempDir(), outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Stderr JSON-escaped secret must be scrubbed in both ErrorMessage and RawOutput.
	res, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: t.TempDir(),
		Prompt:  "test",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 2 {
		t.Fatalf("expected ExitCode 2, got %d", res.ExitCode)
	}
	if strings.Contains(res.ErrorMessage, secret) || strings.Contains(res.ErrorMessage, escaped) {
		t.Fatalf("Engine.Run ErrorMessage leaked stderr escaped secret: %q", res.ErrorMessage)
	}
	if strings.Contains(res.RawOutput, secret) || strings.Contains(res.RawOutput, escaped) {
		t.Fatalf("Engine.Run RawOutput leaked stderr escaped secret: %q", res.RawOutput)
	}

	// 2. Truncated/invalid JSON line, log-prefixed JSON, and pretty-printed JSON.
	cases := []struct {
		name string
		in   string
	}{
		{"truncated_json", `{"type":"message","text":"prefix ` + escaped + ` tail_without_closing_brace`},
		{"log_prefixed", `WARN 2026-12-22 payload={"k":"` + escaped + `"}`},
		{"pretty_multiline", "{\n  \"token\": \"" + escaped + "\"\n}"},
		{"top_level_string", `"` + escaped + `"`},
	}
	for _, tc := range cases {
		got := string(eng.RedactSecrets([]byte(tc.in)))
		if strings.Contains(got, secret) || strings.Contains(got, escaped) {
			t.Fatalf("%s: secret survived redaction: %q", tc.name, got)
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Fatalf("%s: expected [REDACTED] marker, got %q", tc.name, got)
		}
	}

	// 3. Preserves int64 (>2^53), key order, and duplicate keys verbatim.
	preserveIn := `{"z":9007199254740993,"a":"` + escaped + `","z":1}`
	preserveGot := string(eng.RedactSecrets([]byte(preserveIn)))
	preserveWant := `{"z":9007199254740993,"a":"[REDACTED]","z":1}`
	if preserveGot != preserveWant {
		t.Fatalf("format preservation mismatch:\ngot:  %s\nwant: %s", preserveGot, preserveWant)
	}
}

func TestEnforceWritePolicy_DetectsNestedGitDirChmod(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping POSIX chmod test on Windows")
	}
	repo := t.TempDir()
	nestedGit := filepath.Join(repo, "vendor", ".git")
	if err := os.MkdirAll(nestedGit, 0o755); err != nil {
		t.Fatalf("mkdir vendor/.git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedGit, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if err := os.Chmod(nestedGit, 0o700); err != nil {
		t.Fatalf("chmod vendor/.git: %v", err)
	}
	audit, err := EnforceWritePolicy(snap, repo, []string{"vendor/**"}, nil)
	if err == nil {
		t.Fatalf("expected error for unrestored nested .git chmod, got nil (audit=%+v)", audit)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true for nested .git chmod")
	}
}

func TestEnforceWritePolicy_DetectsAndRestoresRepoRootMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping POSIX chmod test on Windows")
	}
	repo := t.TempDir()
	if err := os.Chmod(repo, 0o755); err != nil {
		t.Fatalf("chmod repo 0755: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if err := os.Chmod(repo, 0o700); err != nil {
		t.Fatalf("chmod repo 0700: %v", err)
	}
	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v (audit=%+v)", err, audit)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true for repo root chmod")
	}
	st, err := os.Stat(repo)
	if err != nil {
		t.Fatalf("stat repo: %v", err)
	}
	if got := st.Mode().Perm(); got != 0o755 {
		t.Fatalf("expected repo root mode restored to 0755, got %o", got)
	}
}

func TestEnforceWritePolicy_ReadOnlyRootModeAllowsRootEntryRollback(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("skipping POSIX DAC permission test on Windows or root")
	}
	for _, roMode := range []os.FileMode{0o500, 0o555} {
		t.Run(fmt.Sprintf("%04o", roMode), func(t *testing.T) {
			repo := t.TempDir()
			if err := os.Chmod(repo, 0o755); err != nil {
				t.Fatalf("chmod repo 0755: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(repo, 0o755) })
			if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("keep"), 0o644); err != nil {
				t.Fatalf("write keep.txt: %v", err)
			}
			snap, err := CaptureWorkspaceSnapshot(repo)
			if err != nil {
				t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
			}
			rogue := filepath.Join(repo, "rogue.txt")
			if err := os.WriteFile(rogue, []byte("bad"), 0o644); err != nil {
				t.Fatalf("write rogue.txt: %v", err)
			}
			if err := os.Chmod(repo, roMode); err != nil {
				t.Fatalf("chmod repo %04o: %v", roMode, err)
			}

			audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
			if err != nil {
				t.Fatalf("EnforceWritePolicy should roll back root-level file and restore 0755: %v (audit=%+v)", err, audit)
			}
			if !audit.PolicyViolation {
				t.Fatalf("expected PolicyViolation=true")
			}
			if _, statErr := os.Stat(rogue); !os.IsNotExist(statErr) {
				t.Fatalf("expected rogue.txt to be removed, statErr=%v", statErr)
			}
			st, err := os.Stat(repo)
			if err != nil {
				t.Fatalf("stat repo: %v", err)
			}
			if got := st.Mode().Perm(); got != 0o755 {
				t.Fatalf("expected repo root mode restored to 0755, got %o", got)
			}
		})
	}
}

func TestEnforceWritePolicy_NoReadRootModeRecoversViaParent(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("skipping POSIX DAC permission test on Windows or root")
	}
	for _, noReadMode := range []os.FileMode{0o000, 0o300} {
		t.Run(fmt.Sprintf("%04o", noReadMode), func(t *testing.T) {
			repo := t.TempDir()
			if err := os.Chmod(repo, 0o755); err != nil {
				t.Fatalf("chmod repo 0755: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(repo, 0o755) })
			if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("keep"), 0o644); err != nil {
				t.Fatalf("write keep.txt: %v", err)
			}
			snap, err := CaptureWorkspaceSnapshot(repo)
			if err != nil {
				t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
			}
			rogue := filepath.Join(repo, "rogue.txt")
			if err := os.WriteFile(rogue, []byte("bad"), 0o644); err != nil {
				t.Fatalf("write rogue.txt: %v", err)
			}
			if err := os.Chmod(repo, noReadMode); err != nil {
				t.Fatalf("chmod repo %04o: %v", noReadMode, err)
			}

			audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
			if err == nil {
				t.Fatalf("expected post-run snapshot error for chmod %04o root, got nil", noReadMode)
			}
			if !audit.PolicyViolation {
				t.Fatalf("expected PolicyViolation=true")
			}
			st, statErr := os.Stat(repo)
			if statErr != nil {
				t.Fatalf("expected repo root to be accessible after recovery: %v", statErr)
			}
			if got := st.Mode().Perm(); got != 0o755 {
				t.Fatalf("expected repo root mode restored to 0755, got %o", got)
			}
			if _, rErr := os.Stat(rogue); !os.IsNotExist(rErr) {
				t.Fatalf("expected rogue.txt to be swept during emergency recovery, rErr=%v", rErr)
			}
		})
	}
}

func TestRecoverInaccessibleRootViaParent_RejectsSwappedDirAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("skipping POSIX DAC permission test on Windows or root")
	}
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// 1. Swapping repo for a different directory (different inode) must be rejected.
	decoy := filepath.Join(parent, "decoy")
	if err := os.Mkdir(decoy, 0o755); err != nil {
		t.Fatalf("mkdir decoy: %v", err)
	}
	if err := os.Remove(repo); err != nil {
		t.Fatalf("remove repo: %v", err)
	}
	if err := os.Rename(decoy, repo); err != nil {
		t.Fatalf("rename decoy: %v", err)
	}
	if recoverInaccessibleRootViaParent(snap, repo) {
		t.Fatalf("expected recoverInaccessibleRootViaParent to reject swapped directory inode")
	}

	// 2. Swapping repo for a symlink must be rejected.
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	if err := os.Remove(repo); err != nil {
		t.Fatalf("remove swapped repo: %v", err)
	}
	if err := os.Symlink(target, repo); err != nil {
		t.Fatalf("symlink repo: %v", err)
	}
	if recoverInaccessibleRootViaParent(snap, repo) {
		t.Fatalf("expected recoverInaccessibleRootViaParent to reject symlink")
	}
}

func TestValidateReviewPaths_RejectsControlRunesAndDeduplicates(t *testing.T) {
	if _, err := ValidateReviewPaths([]string{"internal/\x1bfoo"}); err == nil {
		t.Fatalf("expected ESC control rune to be rejected")
	}
	if _, err := ValidateReviewPaths([]string{"internal/foo\tbar"}); err == nil {
		t.Fatalf("expected tab control rune to be rejected")
	}
	got, err := ValidateReviewPaths([]string{"internal/subagent", "./internal/subagent/", "internal/mcp"})
	if err != nil {
		t.Fatalf("ValidateReviewPaths: %v", err)
	}
	want := []string{"internal/subagent", "internal/mcp"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestShortRepoHash_Length128Bits(t *testing.T) {
	h := shortRepoHash("/workspaces/github.com/hsz1273327/workspace-mcp")
	if len(h) != 32 {
		t.Fatalf("expected 32 hex chars (128 bits), got %d (%q)", len(h), h)
	}
}

func TestRedactSecretsWithJSONEscapes_UnpairedSurrogateAndNoPlaceholderRescan(t *testing.T) {
	cases := []struct {
		name      string
		secret    string
		input     string
		want      string
		forbidden string
	}{
		{
			name:      "unpaired_high_before_escaped_secret",
			secret:    "sk-surrogate-6078",
			input:     `{"text":"\uD800\u0073\u006b-surrogate-6078"}`,
			want:      `{"text":"\uD800[REDACTED]"}`,
			forbidden: `\u0073\u006b-surrogate-6078`,
		},
		{
			name:      "unpaired_low_before_escaped_secret",
			secret:    "sk-surrogate-6078",
			input:     `{"text":"\uDC00\u0073\u006b-surrogate-6078"}`,
			want:      `{"text":"\uDC00[REDACTED]"}`,
			forbidden: `\u0073\u006b-surrogate-6078`,
		},
		{
			name:      "unpaired_high_emits_ufffd",
			secret:    "\uFFFD-marker",
			input:     `{"text":"\uD800-marker"}`,
			want:      `{"text":"[REDACTED]"}`,
			forbidden: `\uD800-marker`,
		},
		{
			name:      "high_followed_by_high_both_emit_ufffd_without_swallowing_secret",
			secret:    "sk-surrogate-6078",
			input:     `{"text":"\uD800\uD801\u0073\u006b-surrogate-6078"}`,
			want:      `{"text":"\uD800\uD801[REDACTED]"}`,
			forbidden: `\u0073\u006b-surrogate-6078`,
		},
		{
			name:      "invalid_hex_uZZZZ_does_not_swallow_following_secret",
			secret:    "sk-surrogate-6078",
			input:     `{"text":"\uZZZZ\u0073\u006b-surrogate-6078"}`,
			want:      `{"text":"\uZZZZ[REDACTED]"}`,
			forbidden: `\u0073\u006b-surrogate-6078`,
		},
		{
			name:      "valid_surrogate_pair_decoded_and_redacted",
			secret:    "sk-😀-6078",
			input:     `{"text":"sk-\uD83D\uDE00-6078"}`,
			want:      `{"text":"[REDACTED]"}`,
			forbidden: `\uD83D\uDE00`,
		},
		{
			name:      "single_pass_no_placeholder_rescan",
			secret:    "RED",
			input:     `{"a":"RED","b":"\\"}`,
			want:      `{"a":"[REDACTED]","b":"\\"}`,
			forbidden: `[[REDACTED]`,
		},
		{
			name:      "max_depth_4_layer_json_escaped_secret_redacted",
			secret:    "sk-deep_layer-6276",
			input:     `{"text":"sk-deep` + strings.Repeat(`\`, 8) + `u005flayer-6276"}`,
			want:      `{"text":"[REDACTED]"}`,
			forbidden: `u005f`,
		},
		{
			name:      "adversarial_linear_u005c_chain_bounded_by_depth_cap",
			secret:    "sk-deep_layer-6276",
			input:     `{"text":"sk-deep\u005c` + strings.Repeat(`u005c`, 10000) + `u005flayer-6276"}`,
			want:      `{"text":"sk-deep\u005c` + strings.Repeat(`u005c`, 10000) + `u005flayer-6276"}`,
			forbidden: ``,
		},
		{
			name:      "depth_5_layer_exceeds_cap_unredacted",
			secret:    "sk-deep_layer-6276",
			input:     `{"text":"sk-deep` + strings.Repeat(`\`, 16) + `u005flayer-6276"}`,
			want:      `{"text":"sk-deep` + strings.Repeat(`\`, 16) + `u005flayer-6276"}`,
			forbidden: `[REDACTED]`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(redactSecretsWithJSONEscapes([]byte(tc.input), []string{tc.secret}))
			if got != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
			if tc.forbidden != "" && strings.Contains(got, tc.forbidden) {
				t.Fatalf("output still contained forbidden substring %q: %s", tc.forbidden, got)
			}
		})
	}
}

func TestEngine_FormatSummaryAndRedactSecretsWithExtra_SinglePassAndJSONEscapedBridgeToken(t *testing.T) {
	// End-to-end FormatSummary must not rescan "[REDACTED]" when a secret is a substring like "RED".
	t.Setenv("TEST_REV6183_SHORT_KEY", "RED")
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:       true,
		ReviewEnabled: true,
		Backend:       "pi",
		Runtime:       "direct",
		APIKeyEnvs:    []string{"TEST_REV6183_SHORT_KEY"},
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	raw := []byte(`{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"value=RED \\\\ ok"}]}}`)
	summary := eng.FormatSummary(raw)
	if strings.Contains(summary, "[[REDACTED]") {
		t.Fatalf("FormatSummary rescanned [REDACTED] placeholder: %q", summary)
	}
	if !strings.Contains(summary, "value=[REDACTED]") {
		t.Fatalf("FormatSummary did not redact secret cleanly: %q", summary)
	}

	// RedactSecretsWithExtra must scrub a JSON-escaped 64-hex bridge token even when Engine is nil.
	bridgeToken := strings.Repeat("ab", 32)
	escapedToken := `\u0061\u0062` + bridgeToken[2:]
	payload := []byte(`{"env":"WORKSPACE_MCP_DC_BRIDGE_TOKEN=` + escapedToken + `"}`)
	var nilEng *Engine
	if got := string(nilEng.RedactSecretsWithExtra(payload, bridgeToken)); strings.Contains(got, bridgeToken) || strings.Contains(got, `\u0061\u0062`) || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("nil Engine.RedactSecretsWithExtra failed to scrub JSON-escaped bridge token: %q", got)
	}
	// Combined engine secrets + JSON-escaped bridge token in one pass.
	combined := []byte(`{"k":"RED","t":"` + escapedToken + `"}`)
	gotCombined := string(eng.RedactSecretsWithExtra(combined, bridgeToken))
	wantCombined := `{"k":"[REDACTED]","t":"[REDACTED]"}`
	if gotCombined != wantCombined {
		t.Fatalf("RedactSecretsWithExtra combined mismatch:\ngot:  %s\nwant: %s", gotCombined, wantCombined)
	}
	// Repeated redaction passes over already-redacted output must remain strictly idempotent.
	alreadyRedacted := eng.RedactSecrets(raw)
	twice := eng.RedactSecrets(alreadyRedacted)
	if string(twice) != string(alreadyRedacted) || strings.Contains(string(twice), "[[REDACTED]") {
		t.Fatalf("RedactSecrets not idempotent for placeholder-substring secret: %q", string(twice))
	}
	if summaryTwice := eng.FormatSummary(alreadyRedacted); strings.Contains(summaryTwice, "[[REDACTED]") || !strings.Contains(summaryTwice, "value=[REDACTED]") {
		t.Fatalf("FormatSummary not idempotent on already-redacted raw: %q", summaryTwice)
	}
}

func TestEngine_RunAndFormatSummary_ScrubsDoubleLayerJSONEscapedSecret(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	secret := "sk-double_layer-6204"
	// Double- and triple-escaped JSON strings (\\u005f and \\\\u005f) must be scrubbed
	// across FormatSummary, FinalText, RawOutput, and stderr-derived ErrorMessage.
	doubleEscapedLine := `{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"leaked sk-double\\u005flayer-6204 and triple sk-double\\\\u005flayer-6204"}]}}`
	stderrEscaped := `err sk-double\\u005flayer-6204 and sk-double\\\\u005flayer-6204`
	binDir := t.TempDir()
	fakePi := filepath.Join(binDir, "pi")
	script := "#!/bin/sh\nprintf '%s\\n' '" + doubleEscapedLine + "'\nprintf '%s\\n' '" + stderrEscaped + "' >&2\n"
	if err := os.WriteFile(fakePi, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake pi: %v", err)
	}
	fakeFailPi := filepath.Join(binDir, "pi-fail")
	failScript := "#!/bin/sh\nprintf '%s\\n' '" + stderrEscaped + "' >&2\nexit 1\n"
	if err := os.WriteFile(fakeFailPi, []byte(failScript), 0o755); err != nil {
		t.Fatalf("write fake fail pi: %v", err)
	}
	t.Setenv("TEST_REV6204_DOUBLE_KEY", secret)
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:       true,
		ReviewEnabled: true,
		Backend:       "pi",
		Runtime:       "direct",
		Binary:        fakePi,
		APIKeyEnvs:    []string{"TEST_REV6204_DOUBLE_KEY"},
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	summary := eng.FormatSummary([]byte(doubleEscapedLine))
	if strings.Contains(summary, secret) || strings.Contains(summary, `u005f`) || !strings.Contains(summary, "[REDACTED]") {
		t.Fatalf("FormatSummary leaked multi-layer escaped secret: %q", summary)
	}
	res, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: t.TempDir(),
		Prompt:  "test",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(res.FinalText, secret) || strings.Contains(res.FinalText, `u005f`) || !strings.Contains(res.FinalText, "[REDACTED]") {
		t.Fatalf("Engine.Run FinalText leaked multi-layer escaped secret: %q", res.FinalText)
	}
	if strings.Contains(res.RawOutput, secret) || strings.Contains(res.RawOutput, `u005f`) || !strings.Contains(res.RawOutput, "[REDACTED]") {
		t.Fatalf("Engine.Run RawOutput leaked multi-layer escaped secret: %q", res.RawOutput)
	}

	// Verify stderr-derived ErrorMessage fallback also scrubs multi-layer escaped secrets.
	failEng, err := NewEngine(config.SubagentConfig{
		Enabled:       true,
		ReviewEnabled: true,
		Backend:       "pi",
		Runtime:       "direct",
		Binary:        fakeFailPi,
		APIKeyEnvs:    []string{"TEST_REV6204_DOUBLE_KEY"},
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine fail: %v", err)
	}
	failRes, err := failEng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: t.TempDir(),
		Prompt:  "test-fail",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run fail: %v", err)
	}
	if strings.Contains(failRes.ErrorMessage, secret) || strings.Contains(failRes.ErrorMessage, `u005f`) || !strings.Contains(failRes.ErrorMessage, "[REDACTED]") {
		t.Fatalf("Engine.Run ErrorMessage leaked multi-layer escaped secret: %q", failRes.ErrorMessage)
	}
	if strings.Contains(failRes.RawOutput, secret) || strings.Contains(failRes.RawOutput, `u005f`) {
		t.Fatalf("Engine.Run fail RawOutput leaked multi-layer escaped secret: %q", failRes.RawOutput)
	}
}

func TestEnforceWritePolicy_Non0755BaselinePreservedAfterNoReadRecovery(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("skipping POSIX DAC permission test on Windows or root")
	}
	for _, baseMode := range []os.FileMode{0o500, 0o555} {
		for _, rogueMode := range []os.FileMode{0o000, 0o300} {
			t.Run(fmt.Sprintf("base_%04o_rogue_%04o", baseMode, rogueMode), func(t *testing.T) {
				repo := t.TempDir()
				t.Cleanup(func() { _ = os.Chmod(repo, 0o755) })
				if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("keep"), 0o644); err != nil {
					t.Fatalf("write keep.txt: %v", err)
				}
				if err := os.Chmod(repo, baseMode); err != nil {
					t.Fatalf("chmod baseline %04o: %v", baseMode, err)
				}
				snap, err := CaptureWorkspaceSnapshot(repo)
				if err != nil {
					t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
				}
				if err := os.Chmod(repo, rogueMode); err != nil {
					t.Fatalf("chmod rogue %04o: %v", rogueMode, err)
				}

				audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
				if err == nil {
					t.Fatalf("expected post-run snapshot error for chmod %04o root", rogueMode)
				}
				if !audit.PolicyViolation {
					t.Fatalf("expected PolicyViolation=true")
				}
				st, statErr := os.Stat(repo)
				if statErr != nil {
					t.Fatalf("stat repo after recovery: %v", statErr)
				}
				if got := st.Mode().Perm(); got != baseMode {
					t.Fatalf("expected exact baseline mode %04o restored, got %04o", baseMode, got)
				}
			})
		}
	}
}

func TestRecoverBaselineOnSnapshotError_FailsClosedOnReopenedInodeMismatch(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("skipping POSIX DAC permission test on Windows or root")
	}
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatalf("write keep.txt: %v", err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Replace repo with a brand-new directory (different inode) containing a decoy file.
	decoy := filepath.Join(parent, "decoy")
	if err := os.Mkdir(decoy, 0o755); err != nil {
		t.Fatalf("mkdir decoy: %v", err)
	}
	decoyFile := filepath.Join(decoy, "do_not_touch.txt")
	if err := os.WriteFile(decoyFile, []byte("untouched"), 0o644); err != nil {
		t.Fatalf("write decoy file: %v", err)
	}
	if err := os.RemoveAll(repo); err != nil {
		t.Fatalf("remove original repo: %v", err)
	}
	if err := os.Rename(decoy, repo); err != nil {
		t.Fatalf("rename decoy to repo: %v", err)
	}

	audit := recoverBaselineOnSnapshotError(snap, repo, []string{"docs/**"}, nil)
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true on inode mismatch")
	}
	// Recovery must abort before touching the swapped directory.
	if _, statErr := os.Stat(filepath.Join(repo, "do_not_touch.txt")); statErr != nil {
		t.Fatalf("recovery should not modify swapped directory, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(repo, "keep.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("recovery should not write baseline files into swapped directory, statErr=%v", statErr)
	}
}

func TestRedactSecretsWithJSONEscapes_OverlappingAndSelfOverlapping(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		secrets []string
		want    string
	}{
		{
			name:    "raw_cross_overlap",
			input:   "abcde",
			secrets: []string{"abc", "cde"},
			want:    "[REDACTED]",
		},
		{
			name:    "raw_self_overlap",
			input:   "aaaaa",
			secrets: []string{"aaa"},
			want:    "[REDACTED]",
		},
		{
			name:    "json_escaped_overlap",
			input:   `{"k":"a\nb\nc\nd"}`,
			secrets: []string{"a\nb\nc", "b\nc\nd"},
			want:    `{"k":"[REDACTED]"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(redactSecretsWithJSONEscapes([]byte(tc.input), tc.secrets))
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

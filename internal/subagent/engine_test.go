package subagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestParsePiJSONL(t *testing.T) {
	stream := strings.Join([]string{
		`{"type":"session","id":"sess-42"}`,
		`{"type":"tool_execution_start","toolName":"read"}`,
		`{"type":"tool_execution_start","toolName":"grep"}`,
		`{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"LGTM: no blockers found."}],"stopReason":"stop"}}`,
	}, "\n")

	parsed := ParsePiJSONL([]byte(stream))
	if parsed.SessionID != "sess-42" {
		t.Fatalf("expected session sess-42, got %q", parsed.SessionID)
	}
	if parsed.FinalText != "LGTM: no blockers found." {
		t.Fatalf("unexpected FinalText: %q", parsed.FinalText)
	}
	if parsed.StopReason != "stop" {
		t.Fatalf("unexpected StopReason: %q", parsed.StopReason)
	}
	if len(parsed.ToolCalls) != 2 || parsed.ToolCalls[0] != "read" || parsed.ToolCalls[1] != "grep" {
		t.Fatalf("unexpected ToolCalls: %v", parsed.ToolCalls)
	}

	// Plain text fallback
	plain := ParsePiJSONL([]byte("  plain error text  "))
	if plain.FinalText != "plain error text" || plain.EventCount != 0 {
		t.Fatalf("unexpected plain fallback: %+v", plain)
	}
}

func TestEngineDisabledAndMissingAPIKey(t *testing.T) {
	eng, err := NewEngine(config.SubagentConfig{Enabled: false}, t.TempDir(), nil)
	if err != nil || eng != nil {
		t.Fatalf("expected nil engine when disabled, got (%v, %v)", eng, err)
	}

	_, err = NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		Binary:     "pi",
		APIKeyEnvs: []string{"TEST_MISSING_SUBAGENT_API_KEY_84"},
	}, t.TempDir(), nil)
	if err == nil || !strings.Contains(err.Error(), "TEST_MISSING_SUBAGENT_API_KEY_84") {
		t.Fatalf("expected missing api key error, got %v", err)
	}
}

func TestBuildPiArgsReviewAndDispatch(t *testing.T) {
	t.Setenv("TEST_PI_KEY_84", "sk-test-secret-key")
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:         true,
		Runtime:         "direct",
		Binary:          "pi",
		LLMProvider:     "anthropic",
		Model:           "claude-sonnet",
		ReviewModel:     "claude-opus",
		SessionDir:      "/tmp/sessions",
		APIKeyEnvs:      []string{"TEST_PI_KEY_84"},
		DefaultTimeout:  config.Duration{Duration: time.Minute},
		MaxTimeout:      config.Duration{Duration: 5 * time.Minute},
		ReviewEnabled:   true,
		DispatchEnabled: true,
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	revArgs, err := eng.BuildPiArgs(RunRequest{Mode: ModeReview, Prompt: "Review diff"})
	if err != nil {
		t.Fatalf("BuildPiArgs(review): %v", err)
	}
	joinedRev := strings.Join(revArgs, " ")
	for _, want := range []string{"--mode json", "--tools " + ReadOnlyPiTools, "--no-session", "--provider anthropic", "--model claude-opus"} {
		if !strings.Contains(joinedRev, want) {
			t.Fatalf("review args missing %q: %q", want, joinedRev)
		}
	}
	// Prompt must be delivered via stdin, never argv.
	if strings.Contains(joinedRev, "Review diff") {
		t.Fatalf("prompt must not be placed in argv: %q", joinedRev)
	}

	dispArgs, err := eng.BuildPiArgs(RunRequest{Mode: ModeDispatch, Prompt: "Fix bug", SessionID: "sess_123"})
	if err != nil {
		t.Fatalf("BuildPiArgs(dispatch): %v", err)
	}
	joinedDisp := strings.Join(dispArgs, " ")
	for _, want := range []string{"--mode json", "--session-dir /tmp/sessions", "--session sess_123", "--model claude-sonnet"} {
		if !strings.Contains(joinedDisp, want) {
			t.Fatalf("dispatch args missing %q: %q", want, joinedDisp)
		}
	}
	if strings.Contains(joinedDisp, "--tools") {
		t.Fatalf("dispatch mode should not force read-only --tools: %q", joinedDisp)
	}

	if _, err := eng.BuildPiArgs(RunRequest{Mode: ModeDispatch, Prompt: "Fix", SessionID: "../escape"}); err == nil {
		t.Fatalf("expected invalid session_id error")
	}
}

func TestEngineDirectRunIsolationStdinAndRedaction(t *testing.T) {
	dir := t.TempDir()
	mockPi := filepath.Join(dir, "mock-pi.sh")
	script := `#!/bin/sh
set -eu
PROMPT=$(cat)
printf '{"type":"session","id":"sess-mock-1"}\n'
printf '{"type":"tool_execution_start","toolName":"read"}\n'
printf '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"KEY=%s GH=%s PROMPT=%s ARGS=%s"}],"stopReason":"stop"}}\n' \
  "${TEST_PI_DIRECT_KEY_84:-}" "${GH_TOKEN:-}" "$PROMPT" "$*"
`
	if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock pi: %v", err)
	}

	secret := "sk-ant-super-secret-84"
	t.Setenv("TEST_PI_DIRECT_KEY_84", secret)
	t.Setenv("GH_TOKEN", "ghp_must_not_reach_pi")

	outProc := security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"})
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         mockPi,
		APIKeyEnvs:     []string{"TEST_PI_DIRECT_KEY_84"},
		DefaultTimeout: config.Duration{Duration: 10 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, dir, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: dir,
		Prompt:  "Check code via stdin",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("unexpected exit/timeout: %+v", res)
	}
	if res.SessionID != "sess-mock-1" {
		t.Fatalf("expected sess-mock-1, got %q", res.SessionID)
	}
	// Secret must have been injected into pi AND redacted before returning!
	if strings.Contains(res.FinalText, secret) || strings.Contains(res.RawOutput, secret) {
		t.Fatalf("API key leaked into result: %+v", res)
	}
	if !strings.Contains(res.FinalText, "KEY=[REDACTED]") {
		t.Fatalf("expected KEY=[REDACTED] proving injection + redaction, got %q", res.FinalText)
	}
	// Host GH_TOKEN must NOT have reached pi!
	if !strings.Contains(res.FinalText, "GH= ") {
		t.Fatalf("expected GH_TOKEN to be stripped before pi, got %q", res.FinalText)
	}
	// Prompt must have arrived over stdin!
	if !strings.Contains(res.FinalText, "PROMPT=Check code via stdin ") {
		t.Fatalf("expected prompt delivered via stdin, got %q", res.FinalText)
	}
	// Read-only tools flag must be present in review mode!
	if !strings.Contains(res.FinalText, "--tools "+ReadOnlyPiTools) {
		t.Fatalf("expected read-only tools flag in review args, got %q", res.FinalText)
	}
}

func TestPrepareCommandActiveRunsProtectsIdleReclaim(t *testing.T) {
	dir := t.TempDir()
	mockDocker := filepath.Join(dir, "mock-docker.sh")
	logFile := filepath.Join(dir, "docker.log")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + logFile + `"
if [ "${1:-}" = "inspect" ]; then
  printf 'true\n'
  exit 0
fi
exit 0
`
	if err := os.WriteFile(mockDocker, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:         true,
		Runtime:         "docker",
		DockerImage:     "img:latest",
		DockerBinary:    mockDocker,
		Container:       config.SubagentContainerConfig{NamePrefix: "test-pi-ct"},
		Binary:          "pi",
		DefaultTimeout:  config.Duration{Duration: time.Minute},
		MaxTimeout:      config.Duration{Duration: 5 * time.Minute},
		IdleTTL:         config.Duration{Duration: time.Second},
		DispatchEnabled: true,
	}, dir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	prep, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeDispatch,
		WorkDir: dir,
		Prompt:  "Long async task",
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}

	// While PreparedCommand is active (not yet Released), ReclaimIdle must NOT reclaim even past idle_ttl.
	if eng.ReclaimIdle(context.Background(), time.Now().Add(time.Hour)) {
		t.Fatalf("ReclaimIdle must not remove container while PreparedCommand is active")
	}

	// Cancel in docker mode should issue a container-side kill for the run's pidfile.
	prep.Cancel()
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read docker log: %v", err)
	}
	if !strings.Contains(string(logBytes), "/tmp/ws-pi-"+prep.RunID+".pid") {
		t.Fatalf("expected docker cancel to target pidfile for %s, got log:\n%s", prep.RunID, string(logBytes))
	}

	// Once released, ReclaimIdle should reclaim past idle_ttl.
	prep.Release()
	if !eng.ReclaimIdle(context.Background(), time.Now().Add(time.Hour)) {
		t.Fatalf("expected ReclaimIdle to reclaim container after Release")
	}
}

func TestRunDockerTimeoutAlwaysCancelsContainerProcess(t *testing.T) {
	dir := t.TempDir()
	mockDocker := filepath.Join(dir, "mock-docker-timeout.sh")
	logFile := filepath.Join(dir, "docker-timeout.log")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + logFile + `"
if [ "${1:-}" = "inspect" ]; then
  printf 'true\n'
  exit 0
fi
if [ "${1:-}" = "exec" ] && [ "${2:-}" = "-i" ]; then
  sleep 5
  exit 0
fi
if [ "${1:-}" = "run" ] && [ "${2:-}" = "--rm" ]; then
  sleep 5
  exit 0
fi
exit 0
`
	if err := os.WriteFile(mockDocker, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:         true,
		Runtime:         "docker",
		DockerImage:     "img:latest",
		DockerBinary:    mockDocker,
		Binary:          "pi",
		DefaultTimeout:  config.Duration{Duration: 150 * time.Millisecond},
		MaxTimeout:      config.Duration{Duration: time.Second},
		ReviewEnabled:   true,
		DispatchEnabled: true,
	}, dir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. ModeDispatch timeout kills container-side process group via pidfile.
	resDisp, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeDispatch,
		WorkDir: dir,
		Prompt:  "Trigger dispatch timeout",
	})
	if err != nil {
		t.Fatalf("Run(dispatch): %v", err)
	}
	if !resDisp.TimedOut {
		t.Fatalf("expected dispatch TimedOut=true, got %+v", resDisp)
	}
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read docker log: %v", err)
	}
	if !strings.Contains(string(logBytes), "WORKSPACE_MCP_RUN_ID=") || !strings.Contains(string(logBytes), "kill_tagged TERM") {
		t.Fatalf("expected container-side tagged process cleanup after dispatch timeout, got log:\n%s", string(logBytes))
	}

	// 2. ModeReview timeout force-removes the ephemeral review container.
	resRev, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: dir,
		Prompt:  "Trigger review timeout",
	})
	if err != nil {
		t.Fatalf("Run(review): %v", err)
	}
	if !resRev.TimedOut {
		t.Fatalf("expected review TimedOut=true, got %+v", resRev)
	}
	logBytes2, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read docker log: %v", err)
	}
	if !strings.Contains(string(logBytes2), "rm -f workspace-mcp-subagent-pi-review-") {
		t.Fatalf("expected docker rm -f on ephemeral review container after timeout, got log:\n%s", string(logBytes2))
	}
}

func TestDockerContainerHardeningAndReviewDispatchIsolation(t *testing.T) {
	wsRoot := t.TempDir()
	repoA := filepath.Join(wsRoot, "github.com", "org", "repo-a")
	repoASub := filepath.Join(repoA, "subpkg")
	if err := os.MkdirAll(repoASub, 0o755); err != nil {
		t.Fatal(err)
	}

	mockDocker := filepath.Join(t.TempDir(), "mock-docker-harden.sh")
	logFile := filepath.Join(t.TempDir(), "docker-harden.log")
	script := `#!/bin/sh
set -eu
printf '%s
' "$*" >> "` + logFile + `"
if [ "${1:-}" = "inspect" ]; then
  exit 1
fi
exit 0
`
	if err := os.WriteFile(mockDocker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerImage:  "img:latest",
		DockerBinary: mockDocker,
		Container: config.SubagentContainerConfig{
			NamePrefix: "ws-pi",
			PidsLimit:  128,
			Memory:     "1g",
			CPUs:       "1.5",
		},
		SessionDir:      filepath.Join(t.TempDir(), "sessions"),
		Binary:          "pi",
		DefaultTimeout:  config.Duration{Duration: 5 * time.Second},
		MaxTimeout:      config.Duration{Duration: 10 * time.Second},
		ReviewEnabled:   true,
		DispatchEnabled: true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. ModeReview from subdirectory must mount ONLY repoA as :ro with --read-only, --tmpfs, and security flags.
	if _, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repoASub,
		Prompt:  "Review code",
	}); err != nil {
		t.Fatalf("Run(review): %v", err)
	}
	// 2. ModeDispatch from subdirectory must mount ONLY repoA as :rw with security flags (never parent wsRoot).
	if _, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeDispatch,
		WorkDir: repoASub,
		Prompt:  "Implement feature",
	}); err != nil {
		t.Fatalf("Run(dispatch): %v", err)
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logStr := string(logRaw)

	// Never mount the whole workspace root!
	if strings.Contains(logStr, "-v "+wsRoot+":"+wsRoot) {
		t.Fatalf("subagent container must NEVER mount entire workspaceRoot, got log:\n%s", logStr)
	}

	// 3. ModeReview from a subdirectory inside a detached review worktree must mount the worktree root.
	wtRoot := filepath.Join(wsRoot, ReviewWorktreeDirName, "rev-99-12345")
	wtSub := filepath.Join(wtRoot, "pkg", "sub")
	if err := os.MkdirAll(wtSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: wtSub,
		Prompt:  "Review detached worktree subdir",
	}); err != nil {
		t.Fatalf("Run(review worktree subdir): %v", err)
	}

	logRaw, err = os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logStr = string(logRaw)

	expectedRepoSessionDir := filepath.Join(eng.cfg.SessionDir, shortRepoHash(repoA))
	if strings.Contains(logStr, "-v "+eng.cfg.SessionDir+":"+eng.cfg.SessionDir) {
		t.Fatalf("dispatch container must NOT mount global shared session_dir, got log:\n%s", logStr)
	}

	for _, want := range []string{
		"run --rm -i --name ws-pi-review-",
		"--cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit 128 --memory 1g --cpus 1.5 --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m -v " + repoA + ":" + repoA + ":ro -w " + repoASub,
		"-v " + wtRoot + ":" + wtRoot + ":ro -w " + wtSub,
		"run -d --name ws-pi-dispatch-",
		"--cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit 128 --memory 1g --cpus 1.5 -v " + repoA + ":" + repoA + ":rw -v " + expectedRepoSessionDir + ":" + expectedRepoSessionDir + ":rw",
		"--session-dir " + expectedRepoSessionDir,
	} {
		if !strings.Contains(logStr, want) {
			t.Fatalf("expected docker args %q not found in log:\n%s", want, logStr)
		}
	}
}

func TestDockerScopedDispatchUsesEphemeralContainerAndCleansUp(t *testing.T) {
	wsRoot := t.TempDir()
	repo := filepath.Join(wsRoot, "github.com", "org", "scoped-repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	mockDocker := filepath.Join(t.TempDir(), "mock-docker-scoped.sh")
	logFile := filepath.Join(t.TempDir(), "docker-scoped.log")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + logFile + `"
if [ "${1:-}" = "run" ]; then
  echo '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"scoped ok"}],"stopReason":"stop"}}'
  exit 0
fi
exit 0
`
	if err := os.WriteFile(mockDocker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WORKSPACE_MCP_TEST_DOCKER_BIN", mockDocker)

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:         true,
		Runtime:         "docker",
		DockerBinary:    mockDocker,
		Binary:          "pi",
		SessionDir:      filepath.Join(t.TempDir(), "sessions"),
		DefaultTimeout:  config.Duration{Duration: 5 * time.Second},
		MaxTimeout:      config.Duration{Duration: 10 * time.Second},
		DispatchEnabled: true,
		Container: config.SubagentContainerConfig{
			NamePrefix: "ws-pi",
		},
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := eng.Run(context.Background(), RunRequest{
		Mode:          ModeDispatch,
		WorkDir:       repo,
		Prompt:        "Scoped edit",
		EnforceScope:  true,
		WritablePaths: []string{"docs/**"},
	})
	if err != nil {
		t.Fatalf("Run(scoped dispatch): %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %+v", res)
	}
	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logStr := string(logRaw)
	if !strings.Contains(logStr, "run --rm -i --name ws-pi-dispatch-") {
		t.Fatalf("expected scoped dispatch to use ephemeral docker run --rm container, got log:\n%s", logStr)
	}
	if !strings.Contains(logStr, "rm -f ws-pi-dispatch-") {
		t.Fatalf("expected scoped dispatch to force-remove ephemeral container on completion, got log:\n%s", logStr)
	}
}

func TestDirectScopedDispatchSetsTempDirHomeAndSessionDir(t *testing.T) {
	wsRoot := t.TempDir()
	repo := filepath.Join(wsRoot, "github.com", "org", "direct-scoped")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	sessRoot := filepath.Join(t.TempDir(), "sessions")
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:         true,
		Runtime:         "direct",
		Binary:          "/bin/true",
		SessionDir:      sessRoot,
		DefaultTimeout:  config.Duration{Duration: 5 * time.Second},
		MaxTimeout:      config.Duration{Duration: 10 * time.Second},
		DispatchEnabled: true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	prep, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:          ModeDispatch,
		WorkDir:       repo,
		Prompt:        "Scoped direct edit",
		EnforceScope:  true,
		WritablePaths: []string{"docs/**"},
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	var homeVal string
	for _, kv := range prep.Cmd.Env {
		if strings.HasPrefix(kv, "HOME=") {
			homeVal = strings.TrimPrefix(kv, "HOME=")
		}
	}
	if homeVal == "" || !strings.Contains(homeVal, "workspace-mcp-dispatch-") {
		t.Fatalf("expected per-run dispatch HOME temp dir, got %q", homeVal)
	}
	if _, err := os.Stat(homeVal); err != nil {
		t.Fatalf("expected dispatch temp dir %q to exist before Cancel: %v", homeVal, err)
	}
	if _, err := os.Stat(sessRoot); err != nil {
		t.Fatalf("expected session_dir %q to be created: %v", sessRoot, err)
	}
	prep.Cancel()
	prep.Release()
	if _, err := os.Stat(homeVal); !os.IsNotExist(err) {
		t.Fatalf("expected dispatch temp dir %q to be removed after Release, err=%v", homeVal, err)
	}
}

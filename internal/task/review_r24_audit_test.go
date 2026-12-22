package task

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPrepareGit_PreservesGitTerminalPromptZeroWhenHostCredsDoNotMatch_R24(t *testing.T) {
	c := &ControlCredentials{
		httpsCreds: []gitHTTPSCred{
			{host: "github.com", user: "x-access-token", token: "secret-token"},
		},
		askpassPath:  "/tmp/fake-askpass",
		isolateGit:   true,
		gitUserName:  "Bot",
		gitUserEmail: "bot@example.com",
		allowedHosts: map[string]struct{}{"gitea.example.com": {}},
	}

	baseEnv := []string{
		"PATH=/usr/bin",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/usr/bin/should-be-dropped",
	}
	env, _ := c.prepareGit("gitea.example.com", baseEnv, []string{"fetch", "origin"})

	hasTerminalPromptZero := false
	for _, kv := range env {
		if kv == "GIT_TERMINAL_PROMPT=0" {
			hasTerminalPromptZero = true
		}
		if strings.HasPrefix(kv, "GIT_ASKPASS=") {
			t.Fatalf("expected GIT_ASKPASS to be stripped for non-matching host, got %q", kv)
		}
		if strings.HasPrefix(kv, "WORKSPACE_MCP_GIT_CRED_") {
			t.Fatalf("expected WORKSPACE_MCP_GIT_CRED_* not to leak for non-matching host, got %q", kv)
		}
	}
	if !hasTerminalPromptZero {
		t.Fatalf("expected GIT_TERMINAL_PROMPT=0 to remain set when host-scoped activeHTTPSCreds is empty, got env=%v", env)
	}
}

func TestExtractLiveSubagentSummary_ConcurrentAppendAndPollRace_R24(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "rev-r24-race.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open log file: %v", err)
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "rev-r24-race",
			Kind:    BGTaskKindReview,
			Status:  BGStatusRunning,
			LogPath: logPath,
		},
		buf: newLockedBuffer(64*1024, nil),
	}

	doneWrite := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		defer close(doneWrite)
		defer func() { _ = f.Close() }()

		lines := []string{
			`{"type":"session","id":"sess-r24-race"}`,
		}
		for i := 0; i < 40; i++ {
			lines = append(lines, fmt.Sprintf(`{"type":"tool_execution_start","toolName":"tool_%d"}`, i))
		}
		lines = append(lines, `{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"Final R24 race summary OK"}]}}`)

		for _, line := range lines {
			data := []byte(line + "\n")
			_, _ = f.Write(data)
			_, _ = bt.buf.Write(data)
			time.Sleep(time.Millisecond)
		}
	}()

	var readerWG sync.WaitGroup
	for g := 0; g < 6; g++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				_ = extractLiveSubagentSummary(bt, logPath, true)
				select {
				case <-doneWrite:
					return
				default:
				}
			}
		}()
	}

	writerWG.Wait()
	readerWG.Wait()

	finalSummary := extractLiveSubagentSummary(bt, logPath, false)
	if !strings.Contains(finalSummary, "sess-r24-race") || !strings.Contains(finalSummary, "Final R24 race summary OK") {
		t.Fatalf("unexpected final live summary: %q", finalSummary)
	}
}

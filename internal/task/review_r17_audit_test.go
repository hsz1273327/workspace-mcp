package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestR17LaunchBGTaskClassifiesLogOpenFailureOnShutdownAndTimeout(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name           string
		triggerShut    bool
		triggerTimeout bool
		wantStatus     BGStatus
	}{
		{
			name:       "normal log open failure reports failed",
			wantStatus: BGStatusFailed,
		},
		{
			name:        "shutdown racing log open failure reports killed",
			triggerShut: true,
			wantStatus:  BGStatusKilled,
		},
		{
			name:           "deadline exceeded racing log open failure reports timed_out",
			triggerTimeout: true,
			wantStatus:     BGStatusTimedOut,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Point logDir to a regular file so OutputProcessor.OpenTaskLog fails deterministically.
			badLogDir := filepath.Join(t.TempDir(), "not-a-dir")
			if err := os.WriteFile(badLogDir, []byte("block"), 0o600); err != nil {
				t.Fatal(err)
			}
			guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
			if err != nil {
				t.Fatal(err)
			}
			outProc := security.NewOutputProcessor(badLogDir, 1024, nil)
			mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{
				DefaultBGTimeout: time.Minute,
				MaxBGTimeout:     time.Minute,
				MaxBGTasks:       4,
			})

			timeout := time.Minute
			if tc.triggerTimeout {
				timeout = 5 * time.Millisecond
			}
			var gotStatus BGStatus
			var gotCalled bool
			_, err = mgr.launchBGTask(bgLaunchSpec{
				Kind:         BGTaskKindShell,
				Project:      "github.com/org/repo",
				RepoRoot:     repoDir,
				WorkDir:      repoDir,
				CommandLabel: "test-log-fail",
				Timeout:      timeout,
				Prepare: func(taskCtx context.Context, _ string, _ string) (*bgPreparedCmd, error) {
					if tc.triggerShut {
						mgr.BeginShutdown()
					}
					if tc.triggerTimeout {
						<-taskCtx.Done()
					}
					return &bgPreparedCmd{
						Cmd: exec.Command("/nonexistent/binary/r17"),
						OnComplete: func(status BGStatus) {
							gotCalled = true
							gotStatus = status
						},
					}, nil
				},
			})
			if err == nil {
				t.Fatalf("expected launchBGTask to fail on unwritable log dir")
			}
			if !gotCalled {
				t.Fatalf("expected OnComplete callback to run on log-open failure")
			}
			if gotStatus != tc.wantStatus {
				t.Fatalf("OnComplete status = %q, want %q", gotStatus, tc.wantStatus)
			}
		})
	}
}

func TestR17ClassifyPreStartFailureStatus(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor("", 1024, nil), Limits{})
	if got := mgr.classifyPreStartFailureStatus(context.Background()); got != BGStatusFailed {
		t.Fatalf("normal status = %q, want %q", got, BGStatusFailed)
	}
	dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dlCancel()
	if got := mgr.classifyPreStartFailureStatus(dlCtx); got != BGStatusTimedOut {
		t.Fatalf("deadline status = %q, want %q", got, BGStatusTimedOut)
	}
	mgr.BeginShutdown()
	if got := mgr.classifyPreStartFailureStatus(dlCtx); got != BGStatusKilled {
		t.Fatalf("shutdown status = %q, want %q", got, BGStatusKilled)
	}
}

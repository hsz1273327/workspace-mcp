package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func boolPtr(v bool) *bool { return &v }

func TestAllBGTaskKindsAcceptedByConfigValidation(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = t.TempDir()
	cfg.Notifications.AlwaysNotifyKinds = []string{
		string(BGTaskKindShell),
		string(BGTaskKindClone),
		string(BGTaskKindGit),
		string(BGTaskKindDevContainer),
		string(BGTaskKindReview),
		string(BGTaskKindSubagent),
		string(BGTaskKindExternal),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected all BGTaskKind constants to pass config validation, got: %v", err)
	}
}

func TestCompiledNotificationPolicyShouldNotify(t *testing.T) {
	policy := compileNotificationPolicy(NotificationPolicy{
		AlwaysNotifyKinds: []string{" REVIEW ", "subagent"},
		MinBGDuration:     30 * time.Second,
	})

	cases := []struct {
		name     string
		kind     BGTaskKind
		duration time.Duration
		override *bool
		want     bool
	}{
		{name: "short shell suppressed", kind: BGTaskKindShell, duration: 5 * time.Second, want: false},
		{name: "shell at threshold notifies", kind: BGTaskKindShell, duration: 30 * time.Second, want: true},
		{name: "shell above threshold notifies", kind: BGTaskKindShell, duration: 45 * time.Second, want: true},
		{name: "short review always notifies", kind: BGTaskKindReview, duration: 10 * time.Millisecond, want: true},
		{name: "short subagent always notifies", kind: BGTaskKindSubagent, duration: 10 * time.Millisecond, want: true},
		{name: "short git suppressed", kind: BGTaskKindGit, duration: 2 * time.Second, want: false},
		{name: "override true forces short shell", kind: BGTaskKindShell, duration: 10 * time.Millisecond, override: boolPtr(true), want: true},
		{name: "override false suppresses long shell", kind: BGTaskKindShell, duration: 2 * time.Minute, override: boolPtr(false), want: false},
		{name: "override false suppresses review", kind: BGTaskKindReview, duration: 10 * time.Millisecond, override: boolPtr(false), want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := policy.shouldNotify(tc.kind, tc.duration, tc.override)
			if got != tc.want {
				t.Fatalf("shouldNotify(%q, %v, %v) = %v, want %v", tc.kind, tc.duration, tc.override, got, tc.want)
			}
		})
	}

	zeroMin := compileNotificationPolicy(NotificationPolicy{
		AlwaysNotifyKinds: nil,
		MinBGDuration:     0,
	})
	if !zeroMin.shouldNotify(BGTaskKindShell, time.Millisecond, nil) {
		t.Fatal("expected min_bg_duration=0 to notify short shell tasks")
	}
}

func newTestManagerWithNotifyPolicy(t *testing.T, policy NotificationPolicy) (*Manager, string, *mockNotifier) {
	t.Helper()
	root := t.TempDir()
	proj := "github.com/org/repo"
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(proj)), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(filepath.Join(t.TempDir(), "logs"), 4096, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 8,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
		Notifications:      policy,
	})
	mn := &mockNotifier{ch: make(chan notify.TaskCompletionEvent, 8)}
	mgr.SetNotifier(mn)
	return mgr, proj, mn
}

func TestManagerNotificationFilteringAndPerTaskOverride(t *testing.T) {
	t.Run("short shell suppressed by default policy", func(t *testing.T) {
		mgr, proj, mn := newTestManagerWithNotifyPolicy(t, NotificationPolicy{
			AlwaysNotifyKinds: []string{"review", "subagent"},
			MinBGDuration:     5 * time.Second,
		})
		defer mgr.Shutdown()

		info, err := mgr.StartBG(proj, proj, `echo "fast-bg"`, 5*time.Second)
		if err != nil {
			t.Fatalf("StartBG: %v", err)
		}
		if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 512, 5*time.Second); err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		mgr.notifyWG.Wait()
		select {
		case ev := <-mn.ch:
			t.Fatalf("expected short shell task notification to be suppressed, got %+v", ev)
		default:
		}
	})

	t.Run("short shell with notify=true override forces notification", func(t *testing.T) {
		mgr, proj, mn := newTestManagerWithNotifyPolicy(t, NotificationPolicy{
			AlwaysNotifyKinds: []string{"review", "subagent"},
			MinBGDuration:     5 * time.Second,
		})
		defer mgr.Shutdown()

		notifyFlag := true
		info, err := mgr.StartBGWithOptions(proj, proj, `echo "forced-notify"`, 5*time.Second, StartBGOptions{
			Notify: &notifyFlag,
		})
		if err != nil {
			t.Fatalf("StartBGWithOptions: %v", err)
		}
		// Mutating caller's pointer after launch must not affect stored task override.
		notifyFlag = false

		if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 512, 5*time.Second); err != nil {
			t.Fatalf("WaitBG: %v", err)
		}
		select {
		case ev := <-mn.ch:
			if ev.TaskID != info.ID || ev.Kind != string(BGTaskKindShell) {
				t.Fatalf("unexpected notification event: %+v", ev)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for forced shell notification")
		}
	})

	t.Run("long shell notifies unless notify=false override", func(t *testing.T) {
		mgr, proj, mn := newTestManagerWithNotifyPolicy(t, NotificationPolicy{
			AlwaysNotifyKinds: []string{"review", "subagent"},
			MinBGDuration:     80 * time.Millisecond,
		})
		defer mgr.Shutdown()

		info1, err := mgr.StartBG(proj, proj, `sleep 0.15; echo "long-bg"`, 5*time.Second)
		if err != nil {
			t.Fatalf("StartBG long: %v", err)
		}
		if _, err := mgr.WaitBG(context.Background(), info1.ID, 0, 512, 5*time.Second); err != nil {
			t.Fatalf("WaitBG long: %v", err)
		}
		select {
		case ev := <-mn.ch:
			if ev.TaskID != info1.ID {
				t.Fatalf("unexpected notification task_id=%q want %q", ev.TaskID, info1.ID)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for long shell notification")
		}

		info2, err := mgr.StartBGWithOptions(proj, proj, `sleep 0.15; echo "muted-bg"`, 5*time.Second, StartBGOptions{
			Notify: boolPtr(false),
		})
		if err != nil {
			t.Fatalf("StartBGWithOptions muted: %v", err)
		}
		if _, err := mgr.WaitBG(context.Background(), info2.ID, 0, 512, 5*time.Second); err != nil {
			t.Fatalf("WaitBG muted: %v", err)
		}
		mgr.notifyWG.Wait()
		select {
		case ev := <-mn.ch:
			t.Fatalf("expected notify=false to suppress long shell notification, got %+v", ev)
		default:
		}
	})

	t.Run("short review and subagent tasks always notify", func(t *testing.T) {
		mgr, proj, mn := newTestManagerWithNotifyPolicy(t, NotificationPolicy{
			AlwaysNotifyKinds: []string{"review", "subagent"},
			MinBGDuration:     5 * time.Second,
		})
		defer mgr.Shutdown()

		repoRoot := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
		for _, tc := range []struct {
			prefix string
			kind   BGTaskKind
		}{
			{prefix: "rev", kind: BGTaskKindReview},
			{prefix: "sub", kind: BGTaskKindSubagent},
		} {
			info, err := mgr.StartExternalBG(ExternalBGOptions{
				IDPrefix:     tc.prefix,
				Kind:         tc.kind,
				Project:      proj,
				RepoRoot:     repoRoot,
				WorkDir:      repoRoot,
				CommandLabel: "pi " + string(tc.kind),
				RuntimeMode:  runtime.ModeDirect,
				Timeout:      5 * time.Second,
				Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
					cmd := exec.CommandContext(taskCtx, "echo", "done")
					cmd.Dir = repoRoot
					return cmd, nil, nil
				},
			})
			if err != nil {
				t.Fatalf("StartExternalBG(%s): %v", tc.kind, err)
			}
			if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 512, 5*time.Second); err != nil {
				t.Fatalf("WaitBG(%s): %v", tc.kind, err)
			}
			select {
			case ev := <-mn.ch:
				if ev.TaskID != info.ID || ev.Kind != string(tc.kind) {
					t.Fatalf("unexpected event for %s: %+v", tc.kind, ev)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for %s notification", tc.kind)
			}
		}
	})
}

package task

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSlowSyncAdvisoryThreshold(t *testing.T) {
	cases := []struct {
		name           string
		maxSyncTimeout time.Duration
		want           time.Duration
	}{
		{name: "default_45s_caps_at_25s", maxSyncTimeout: 45 * time.Second, want: 25 * time.Second},
		{name: "larger_60s_caps_at_25s", maxSyncTimeout: 60 * time.Second, want: 25 * time.Second},
		{name: "lower_30s_scales_to_60pct", maxSyncTimeout: 30 * time.Second, want: 18 * time.Second},
		{name: "subsecond_scales_to_60pct", maxSyncTimeout: 200 * time.Millisecond, want: 120 * time.Millisecond},
		{name: "zero_falls_back_to_25s", maxSyncTimeout: 0, want: 25 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := slowSyncAdvisoryThreshold(tc.maxSyncTimeout); got != tc.want {
				t.Fatalf("slowSyncAdvisoryThreshold(%v) = %v, want %v", tc.maxSyncTimeout, got, tc.want)
			}
		})
	}
}

func TestBuildSlowSyncAdvisoryHint(t *testing.T) {
	// Below threshold and not timed out -> empty hint (zero noise).
	if got := buildSlowSyncAdvisoryHint(24900*time.Millisecond, 30*time.Second, 45*time.Second, false); got != "" {
		t.Fatalf("expected empty hint below threshold, got %q", got)
	}

	// At threshold -> advisory hint referencing start_bg + bg_task.
	slow := buildSlowSyncAdvisoryHint(25*time.Second, 30*time.Second, 45*time.Second, false)
	if !strings.Contains(slow, "start_bg") || !strings.Contains(slow, `bg_task(action="wait")`) {
		t.Fatalf("expected slow advisory hint to mention start_bg and bg_task, got %q", slow)
	}

	// Timed out -> always emits timeout advisory even when duration is below threshold.
	to := buildSlowSyncAdvisoryHint(5*time.Second, 5*time.Second, 45*time.Second, true)
	if !strings.Contains(to, "timed out") || !strings.Contains(to, "start_bg") || !strings.Contains(to, `bg_task(action="wait")`) {
		t.Fatalf("expected timeout advisory hint, got %q", to)
	}
}

func TestRunBashSlowSyncAdvisoryHint(t *testing.T) {
	mgr, proj := newTestManager(t, 2)
	mgr.limits.DefaultSyncTimeout = 200 * time.Millisecond
	mgr.limits.MaxSyncTimeout = 250 * time.Millisecond // threshold = 150ms

	// 1. Fast command: no hint and JSON omits "hint" completely.
	fastRes, err := mgr.RunBash(context.Background(), proj, proj, "echo fast", 0)
	if err != nil {
		t.Fatalf("fast RunBash failed: %v", err)
	}
	if fastRes.ExitCode != 0 || fastRes.TimedOut {
		t.Fatalf("unexpected fast result: %+v", fastRes)
	}
	if fastRes.Hint != "" {
		t.Fatalf("expected empty hint for fast command, got %q", fastRes.Hint)
	}
	rawFast, err := json.Marshal(fastRes)
	if err != nil {
		t.Fatalf("marshal fast result: %v", err)
	}
	if strings.Contains(string(rawFast), `"hint"`) {
		t.Fatalf("expected fast SyncResult JSON to omit hint key, got %s", string(rawFast))
	}

	// 2. Slow (but non-timed-out) command: exit_code unchanged, hint present.
	slowRes, err := mgr.RunBash(context.Background(), proj, proj, "sleep 0.18; echo slow", 250*time.Millisecond)
	if err != nil {
		t.Fatalf("slow RunBash failed: %v", err)
	}
	if slowRes.ExitCode != 0 || slowRes.TimedOut {
		t.Fatalf("unexpected slow result: %+v", slowRes)
	}
	if !strings.Contains(slowRes.Hint, "start_bg") || !strings.Contains(slowRes.Hint, `bg_task(action="wait")`) {
		t.Fatalf("expected slow advisory hint, got %q", slowRes.Hint)
	}

	// 3. Timed-out command: timed_out=true and timeout advisory hint present.
	toRes, err := mgr.RunBash(context.Background(), proj, proj, "sleep 1", 100*time.Millisecond)
	if err != nil {
		t.Fatalf("timed-out RunBash returned error: %v", err)
	}
	if !toRes.TimedOut {
		t.Fatalf("expected timed_out=true, got %+v", toRes)
	}
	if !strings.Contains(toRes.Hint, "timed out") || !strings.Contains(toRes.Hint, "start_bg") {
		t.Fatalf("expected timeout advisory hint, got %q", toRes.Hint)
	}
}

func TestRunPythonSlowSyncAdvisoryHint(t *testing.T) {
	mgr, proj := newTestManager(t, 2)
	mgr.limits.DefaultSyncTimeout = 200 * time.Millisecond
	mgr.limits.MaxSyncTimeout = 250 * time.Millisecond // threshold = 150ms

	fastRes, err := mgr.RunPython(context.Background(), proj, proj, "print('ok')", 0)
	if err != nil {
		t.Fatalf("fast RunPython failed: %v", err)
	}
	if fastRes.Hint != "" {
		t.Fatalf("expected empty hint for fast RunPython, got %q", fastRes.Hint)
	}

	slowRes, err := mgr.RunPython(context.Background(), proj, proj, "import time; time.sleep(0.18); print('slow')", 250*time.Millisecond)
	if err != nil {
		t.Fatalf("slow RunPython failed: %v", err)
	}
	if slowRes.ExitCode != 0 || slowRes.TimedOut {
		t.Fatalf("unexpected slow RunPython result: %+v", slowRes)
	}
	if !strings.Contains(slowRes.Hint, "start_bg") {
		t.Fatalf("expected slow RunPython advisory hint, got %q", slowRes.Hint)
	}
}

func TestRunSyncBridgeSkipsMCPStartBGHint(t *testing.T) {
	mgr, proj := newTestManager(t, 2)
	mgr.limits.DefaultSyncTimeout = 200 * time.Millisecond
	mgr.limits.MaxSyncTimeout = 250 * time.Millisecond // threshold = 150ms

	// Invoke runSyncWithOptions with allowDuringScopedDispatch=true (bridge mode) in direct mode
	// to confirm subagent bridge calls do not emit MCP-only start_bg hints.
	res, err := mgr.runSyncWithOptions(
		context.Background(),
		proj,
		proj,
		"bash",
		[]string{"-c", "sleep 0.18; echo bridge"},
		250*time.Millisecond,
		true,
		true,
		false,
		"",
	)
	if err != nil {
		t.Fatalf("bridge runSyncWithOptions failed: %v", err)
	}
	if res.Hint != "" {
		t.Fatalf("expected empty hint for subagent bridge call, got %q", res.Hint)
	}
}

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReclaimIdle_EvictsEvenWhenTouchIfTrackedRunsDuringStop(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	cur := now
	e := NewDevContainerExecutor("devcontainer")
	e.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	ws := t.TempDir()
	e.Touch(ws)

	mu.Lock()
	cur = now.Add(2 * time.Hour)
	mu.Unlock()

	e.stopFn = func(_ context.Context, folder string) error {
		// Simulate concurrent activity refreshing lastUsed after stale check.
		e.TouchIfTracked(folder)
		return nil
	}

	reclaimed := e.ReclaimIdle(context.Background(), time.Hour, nil)
	if len(reclaimed) != 1 || reclaimed[0] != normalizeRepoKey(ws) {
		t.Fatalf("expected %q to be reclaimed, got %v", normalizeRepoKey(ws), reclaimed)
	}
	if e.IsTracked(ws) {
		t.Fatalf("expected %q to be evicted after successful stop even with concurrent TouchIfTracked", ws)
	}
}

func TestRebaseMountHelpers_RejectEscapingPath(t *testing.T) {
	ws := t.TempDir()
	if err := rebaseMountMap(map[string]any{"type": "bind", "source": "../escape", "target": "/mnt"}, ws); err == nil {
		t.Fatalf("expected rebaseMountMap to reject escaping relative path")
	}
	if _, _, err := rebaseCommaMountSpec("type=bind,source=../escape,target=/mnt", ws); err == nil {
		t.Fatalf("expected rebaseCommaMountSpec to reject escaping relative path")
	}
	if _, _, err := rebaseVolumeSpec("../escape:/mnt", ws); err == nil {
		t.Fatalf("expected rebaseVolumeSpec to reject escaping relative path")
	}
	cfg := map[string]any{
		"mounts": []any{"../escape:/mnt"},
	}
	if err := normalizeOverrideMountPaths(cfg, ws); err == nil {
		t.Fatalf("expected normalizeOverrideMountPaths to propagate escaping path error")
	}
}

func TestReadFile_BoundsOversizedStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell shim test runs on unix")
	}
	ws := t.TempDir()
	binDir := t.TempDir()
	fakeCLI := filepath.Join(binDir, "devcontainer")
	script := "#!/bin/sh\nhead -c 200000 /dev/zero | tr '\\0' 'E' >&2\nexit 1\n"
	if err := os.WriteFile(fakeCLI, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake devcontainer: %v", err)
	}
	e := NewDevContainerExecutor(fakeCLI)
	e.validateFn = func(string) error { return nil }
	e.isRunningFn = func(context.Context, string) (bool, error) { return true, nil }

	_, err := e.ReadFile(context.Background(), ws, "/tmp/demo.txt", 1024)
	if err == nil {
		t.Fatalf("expected ReadFile to return error on non-zero exit")
	}
	if !strings.Contains(err.Error(), "[stderr truncated]") {
		t.Fatalf("expected truncated stderr marker, got error len=%d", len(err.Error()))
	}
	if len(err.Error()) > 70*1024 {
		t.Fatalf("expected bounded error message, got len=%d", len(err.Error()))
	}
}

func TestRouterResolveChecked_ConcurrentTransitionNoWedge(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	router := NewRouter(ModeAuto, nil, "devcontainer")

	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = os.MkdirAll(dcDir, 0o755)
			_ = os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644)
			_ = os.RemoveAll(dcDir)
		}
		close(done)
	}()

	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					_, _ = router.ResolveChecked("github.com/org/repo", ws)
				}
			}
		}()
	}
	wg.Wait()

	key := normalizeRepoKey(ws)
	router.mu.Lock()
	_, inDirect := router.knownDirectRepos[key]
	_, inDev := router.knownDevContainerRepos[key]
	router.mu.Unlock()
	if inDirect && inDev {
		t.Fatalf("repository %q ended up in both knownDirectRepos and knownDevContainerRepos", key)
	}
}

func TestTrackingKeys_NormalizedAndIgnoreEmpty(t *testing.T) {
	e := NewDevContainerExecutor("devcontainer")
	r := NewRouter(ModeAuto, nil, "devcontainer")
	e.Touch("")
	e.Touch("   ")
	r.MarkDevContainerTracked("")
	if e.IsTracked("") || len(e.lastUsed) != 0 {
		t.Fatalf("expected empty keys to be ignored, got %v", e.lastUsed)
	}

	ws := t.TempDir()
	e.Touch(ws + string(os.PathSeparator))
	if !e.IsTracked(ws) {
		t.Fatalf("expected trailing-slash Touch to match clean IsTracked")
	}
	if _, ok := e.LastUsed(ws); !ok {
		t.Fatalf("expected trailing-slash Touch to match clean LastUsed")
	}
	e.TouchIfTracked(ws + string(os.PathSeparator))
	if len(e.lastUsed) != 1 {
		t.Fatalf("expected single normalized key in lastUsed, got %v", e.lastUsed)
	}
}

func TestStripJSONC_RejectsUnterminatedBlockCommentAndLeadingComma(t *testing.T) {
	if _, err := stripJSONC([]byte(`{"image":"debian" /* unterminated`)); err == nil {
		t.Fatalf("expected error for unterminated block comment")
	}
	for _, raw := range []string{`{"runArgs":[,1]}`, `{"runArgs":[ , ]}`} {
		cleaned, err := stripJSONC([]byte(raw))
		if err != nil {
			continue
		}
		var cfg map[string]any
		if err := json.Unmarshal(cleaned, &cfg); err == nil {
			t.Fatalf("expected malformed JSONC %q to fail unmarshal after stripJSONC, got %s", raw, cleaned)
		}
	}
}

func TestStop_EvictsNormalizedTrailingSlashKey(t *testing.T) {
	e := NewDevContainerExecutor("devcontainer")
	ws := t.TempDir()
	var gotRunningArg, gotStopArg string
	e.isRunningFn = func(_ context.Context, folder string) (bool, error) {
		gotRunningArg = folder
		return true, nil
	}
	e.stopFn = func(_ context.Context, folder string) error {
		gotStopArg = folder
		return nil
	}
	e.Touch(ws)
	stopped, err := e.Stop(context.Background(), ws+string(os.PathSeparator))
	if err != nil || !stopped {
		t.Fatalf("Stop failed: stopped=%v err=%v", stopped, err)
	}
	if gotRunningArg != ws || gotStopArg != ws {
		t.Fatalf("expected normalized folder %q passed to callbacks, got isRunning=%q stop=%q", ws, gotRunningArg, gotStopArg)
	}
	if e.IsTracked(ws) {
		t.Fatalf("expected Stop with trailing slash to evict normalized key %q", ws)
	}

	// When status check fails, Stop must NOT evict tracking.
	e.Touch(ws)
	e.isRunningFn = func(_ context.Context, _ string) (bool, error) {
		return false, os.ErrPermission
	}
	if stopped, err := e.Stop(context.Background(), ws+string(os.PathSeparator)); err == nil || stopped {
		t.Fatalf("expected Stop error on status lookup failure, got stopped=%v err=%v", stopped, err)
	}
	if !e.IsTracked(ws) {
		t.Fatalf("expected tracking retained when status lookup fails")
	}
}

func TestBuildDevContainerUpArgs_FailsClosedOnMissingConfig(t *testing.T) {
	e := NewDevContainerExecutor("devcontainer")
	// Even with a permissive validateFn, buildDevContainerUpArgs must fail closed when
	// resolveDevContainerConfig hits os.ErrNotExist instead of running unpinned.
	e.validateFn = func(string) error { return nil }
	ws := t.TempDir()
	_, _, err := e.buildDevContainerUpArgs(ws, false)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist error for missing devcontainer.json, got %v", err)
	}
}

func TestRouter_MarkDevContainerTrackedClearsKnownDirectRepo(t *testing.T) {
	ws := t.TempDir()
	r := NewRouter(ModeAuto, nil, "devcontainer")
	if exec, err := r.ResolveChecked("github.com/org/repo", ws); err != nil || exec.Mode() != ModeDirect {
		t.Fatalf("expected initial direct resolve, got exec=%v err=%v", exec, err)
	}
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	r.MarkDevContainerTracked(ws)
	exec, err := r.ResolveChecked("github.com/org/repo", ws)
	if err != nil || exec.Mode() != ModeDevContainer {
		t.Fatalf("expected explicit MarkDevContainerTracked to allow DevContainer resolve, got exec=%v err=%v", exec, err)
	}
}

func TestRebaseCommaMountSpec_PropagatesParseError(t *testing.T) {
	ws := t.TempDir()
	badSpecs := []string{
		`type=bind,source="unterminated,target=/mnt`,
		`ro=true, source="unterminated,target=/mnt`,
		`consistency=cached, type=bind, source="unterminated`,
	}
	for _, badSpec := range badSpecs {
		if _, _, err := rebaseCommaMountSpec(badSpec, ws); err == nil {
			t.Fatalf("expected rebaseCommaMountSpec to reject %q", badSpec)
		}
		if _, _, err := rebaseMountString(badSpec, ws); err == nil {
			t.Fatalf("expected rebaseMountString to reject %q", badSpec)
		}
		cfg := map[string]any{"mounts": []any{badSpec}}
		if err := normalizeOverrideMountPaths(cfg, ws); err == nil {
			t.Fatalf("expected normalizeOverrideMountPaths to reject %q", badSpec)
		}
	}
}

func TestPrepareAndCleanupExecution_NormalizeRepoPath(t *testing.T) {
	e := disableDevContainerValidation(NewDevContainerExecutor("devcontainer"))
	e.isRunningFn = func(context.Context, string) (bool, error) { return true, nil }
	var gotCleanupFolder string
	e.cleanupExecFn = func(_ context.Context, folder, _ string) error {
		gotCleanupFolder = folder
		return nil
	}
	ws := t.TempDir()
	aliased := ws + string(os.PathSeparator)

	cmd, err := e.PrepareCommand(context.Background(), CommandSpec{
		RepoRoot: aliased,
		WorkDir:  aliased,
		Command:  "true",
	})
	if err != nil {
		t.Fatalf("PrepareCommand failed: %v", err)
	}
	var gotWorkspaceArg string
	for i := 0; i+1 < len(cmd.Args); i++ {
		if cmd.Args[i] == "--workspace-folder" {
			gotWorkspaceArg = cmd.Args[i+1]
			break
		}
	}
	if gotWorkspaceArg != ws {
		t.Fatalf("expected normalized --workspace-folder %q, got %q", ws, gotWorkspaceArg)
	}

	if err := e.CleanupExecution(context.Background(), aliased, "exec-1"); err != nil {
		t.Fatalf("CleanupExecution failed: %v", err)
	}
	if gotCleanupFolder != ws {
		t.Fatalf("expected normalized cleanup folder %q, got %q", ws, gotCleanupFolder)
	}
}

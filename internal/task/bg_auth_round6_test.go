package task

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBGTaskAtomicProjectAuthorization(t *testing.T) {
	mgr, repoRoot := newTestManager(t, 4)

	// 1. Missing task ID must return not-found immediately without invoking authorize.
	authCalled := false
	denyAll := func(project string) error {
		authCalled = true
		return errors.New("access_denied: " + project)
	}
	if _, err := mgr.PollBGAuthorized("bg-999999", 0, 1024, denyAll); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("PollBGAuthorized missing ID: got %v, want not found", err)
	}
	if _, err := mgr.WaitBGWithOptions(context.Background(), "bg-999999", 0, 1024, WaitBGOptions{
		WaitTimeout: time.Second,
		Authorize:   denyAll,
	}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("WaitBGWithOptions missing ID: got %v, want not found", err)
	}
	if _, err := mgr.KillBGAuthorized("bg-999999", denyAll); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("KillBGAuthorized missing ID: got %v, want not found", err)
	}
	if authCalled {
		t.Fatal("authorize callback should not be invoked when task ID is missing")
	}

	// 2. Start a task belonging to github.com/org/demo; verify unauthorized project B is rejected on Poll, Wait, and Kill.
	info, err := mgr.StartBG("github.com/org/demo", repoRoot, "sleep 10", 30*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}

	onlyProjectB := func(project string) error {
		if project != "github.com/org/project-b" {
			return errors.New("access_denied: project mismatch " + project)
		}
		return nil
	}
	if _, err := mgr.PollBGAuthorized(info.ID, 0, 1024, onlyProjectB); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("expected PollBGAuthorized to deny cross-project access, got %v", err)
	}
	if _, err := mgr.WaitBGWithOptions(context.Background(), info.ID, 0, 1024, WaitBGOptions{
		WaitTimeout: time.Second,
		Authorize:   onlyProjectB,
	}); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("expected WaitBGWithOptions to deny cross-project access, got %v", err)
	}
	if _, err := mgr.KillBGAuthorized(info.ID, onlyProjectB); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("expected KillBGAuthorized to deny cross-project access, got %v", err)
	}

	// 3. Authorized owning project can poll and kill the task cleanly.
	onlyDemo := func(project string) error {
		if project != "github.com/org/demo" {
			return errors.New("access_denied: project mismatch " + project)
		}
		return nil
	}
	if _, err := mgr.PollBGAuthorized(info.ID, 0, 1024, onlyDemo); err != nil {
		t.Fatalf("expected PollBGAuthorized to allow owning project, got %v", err)
	}
	if _, err := mgr.KillBGAuthorized(info.ID, onlyDemo); err != nil {
		t.Fatalf("expected KillBGAuthorized to allow owning project, got %v", err)
	}
}

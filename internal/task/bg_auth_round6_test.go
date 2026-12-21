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
	if _, err := mgr.PollBGAuthorized("bg-999999", 0, 1024, denyAll); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("PollBGAuthorized missing ID: got %v, want not found", err)
	}
	if _, err := mgr.WaitBGWithOptions(context.Background(), "bg-999999", 0, 1024, WaitBGOptions{
		WaitTimeout: time.Second,
		Authorize:   denyAll,
	}); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("WaitBGWithOptions missing ID: got %v, want not found", err)
	}
	if _, err := mgr.KillBGAuthorized("bg-999999", denyAll); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("KillBGAuthorized missing ID: got %v, want not found", err)
	}
	if _, err := mgr.TailBGAuthorized("bg-999999", 1024, denyAll); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("TailBGAuthorized missing ID: got %v, want ErrTaskNotFound", err)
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

func TestParseCanonicalCloneURLRejectsReservedSegments(t *testing.T) {
	policy := cloneHostPolicy{
		allowed: map[string]struct{}{
			"github.com":             {},
			".git":                   {},
			".git.":                  {},
			".workspace-mcp-review":  {},
			".workspace-mcp-review.": {},
		},
	}
	cases := []string{
		"https://github.com/.git/demo.git",
		"https://github.com/.GIT/demo.git",
		"https://github.com/.git./demo.git",
		"https://github.com/.GIT../demo.git",
		"https://github.com/org/.git.git",
		"https://github.com/org/.GIT",
		"https://github.com/org/.git.",
		"https://github.com/org/.GIT.",
		"https://github.com/.workspace-mcp-review/demo.git",
		"https://github.com/.workspace-mcp-review./demo.git",
		"https://github.com/org/.workspace-mcp-review.git",
		"https://github.com/org/.workspace-mcp-review.",
		"https://.git/org/demo.git",
		"https://.git./org/demo.git",
		"https://.workspace-mcp-review/org/demo.git",
		"https://.workspace-mcp-review./org/demo.git",
	}
	for _, raw := range cases {
		if _, _, _, _, err := parseCanonicalCloneURLWithPolicy(raw, policy); err == nil {
			t.Fatalf("parseCanonicalCloneURLWithPolicy(%q) succeeded, want rejection for reserved segment", raw)
		}
	}

	structuredCases := []CloneRepoOptions{
		{Host: "github.com", Owner: ".git.", Repo: "demo", AllowedCloneHosts: []string{"github.com"}},
		{Host: "github.com", Owner: "org", Repo: ".git.", AllowedCloneHosts: []string{"github.com"}},
		{Host: "github.com", Owner: "org", Repo: ".workspace-mcp-review.", AllowedCloneHosts: []string{"github.com"}},
		{Host: "github.com", Owner: ".workspace-mcp-review.", Repo: "demo", AllowedCloneHosts: []string{"github.com"}},
		{Host: ".git.", Owner: "org", Repo: "demo", AllowedCloneHosts: []string{".git."}},
		{Host: ".workspace-mcp-review.", Owner: "org", Repo: "demo", AllowedCloneHosts: []string{".workspace-mcp-review."}},
	}
	for _, opts := range structuredCases {
		if _, _, err := resolveCloneTarget(opts); err == nil {
			t.Fatalf("resolveCloneTarget(%+v) succeeded, want rejection for reserved segment", opts)
		}
	}
}

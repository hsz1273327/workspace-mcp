package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestParseCanonicalCloneURL(t *testing.T) {
	valid := []struct {
		url       string
		wantHost  string
		wantOwner string
		wantRepo  string
		wantID    string
	}{
		{"https://github.com/hsz1273327/workspace-mcp.git", "github.com", "hsz1273327", "workspace-mcp", "github.com/hsz1273327/workspace-mcp"},
		{"https://github.com/org/demo", "github.com", "org", "demo", "github.com/org/demo"},
		{"http://127.0.0.1:3000/team/service.git", "127.0.0.1", "team", "service", "127.0.0.1/team/service"},
		{"ssh://git@github.com:2222/team/service.git", "github.com", "team", "service", "github.com/team/service"},
		{"git@github.com:org/private-repo.git", "github.com", "org", "private-repo", "github.com/org/private-repo"},
	}
	for _, tc := range valid {
		host, owner, repo, id, err := parseCanonicalCloneURL(tc.url)
		if err != nil {
			t.Fatalf("parseCanonicalCloneURL(%q) unexpected error: %v", tc.url, err)
		}
		if host != tc.wantHost || owner != tc.wantOwner || repo != tc.wantRepo || id != tc.wantID {
			t.Fatalf("parseCanonicalCloneURL(%q) = (%q,%q,%q,%q), want (%q,%q,%q,%q)",
				tc.url, host, owner, repo, id, tc.wantHost, tc.wantOwner, tc.wantRepo, tc.wantID)
		}
	}

	invalid := []string{
		"",
		"   ",
		"-u/bin/sh",
		"--upload-pack=evil",
		"file:///tmp/repo.git",
		"ext::sh -c whoami",
		"/local/path/repo",
		"github.com/org/repo",
		"https://github.com/only-owner",
		"https://github.com/org/sub/repo.git",
		"https://github.com/../etc/passwd",
		"git@github.com:../repo.git",
		"https://github.com/org/repo.git --help",
		"ssh://git@-oProxyCommand=evil/owner/repo.git",
		"git@-oProxyCommand=evil:owner/repo.git",
		"ssh://-oProxyCommand=evil@github.com/owner/repo.git",
		"-oProxyCommand=evil@github.com:owner/repo.git",
		"@github.com:owner/repo.git",
		"https://token@github.com/org/repo.git",
		"https://user:pass@github.com/org/repo.git",
		"http://user:pass@gitea.example.com/team/repo.git",
		"ssh://git:secret@github.com/org/repo.git",
		"https://github.com/org/repo%1b.git",
		"https://github.com/org/repo%7f.git",
		"https://github.com/org/repo%0a.git",
	}
	for _, raw := range invalid {
		if _, _, _, _, err := parseCanonicalCloneURL(raw); err == nil {
			t.Errorf("expected parseCanonicalCloneURL(%q) to fail", raw)
		}
	}
}

func TestCloneHostSchemeAndAllowlistPolicy(t *testing.T) {
	if _, _, _, _, err := parseCanonicalCloneURL("http://gitea.example.com/team/repo.git"); err == nil || !strings.Contains(err.Error(), "plaintext http") {
		t.Fatalf("expected non-loopback plaintext http rejection, got %v", err)
	}
	if _, _, _, _, err := parseCanonicalCloneURL("https://unknown.example.com/team/repo.git"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected unknown clone host rejection, got %v", err)
	}
	// Loopback http remains allowed for local tests.
	if _, _, _, _, err := parseCanonicalCloneURL("http://localhost:3000/team/repo.git"); err != nil {
		t.Fatalf("expected loopback http clone to be allowed, got %v", err)
	}
	// Workspace allowed_clone_hosts allows https clones to that host.
	if _, proj, err := resolveCloneTarget(CloneRepoOptions{
		URL:               "https://git.corp.example.com/team/repo.git",
		AllowedCloneHosts: []string{"git.corp.example.com"},
	}); err != nil || proj != "git.corp.example.com/team/repo" {
		t.Fatalf("expected allowed_clone_hosts to permit https clone, proj=%q err=%v", proj, err)
	}
	// Plaintext http requires explicit insecure host configuration.
	if _, _, err := resolveCloneTarget(CloneRepoOptions{
		URL:               "http://git.corp.example.com/team/repo.git",
		AllowedCloneHosts: []string{"git.corp.example.com"},
	}); err == nil || !strings.Contains(err.Error(), "plaintext http") {
		t.Fatalf("expected non-insecure http host to remain rejected, got %v", err)
	}
	if _, proj, err := resolveCloneTarget(CloneRepoOptions{
		URL:                "http://git.corp.example.com/team/repo.git",
		AllowedCloneHosts:  []string{"git.corp.example.com"},
		InsecureCloneHosts: []string{"git.corp.example.com"},
	}); err != nil || proj != "git.corp.example.com/team/repo" {
		t.Fatalf("expected configured insecure host to permit http clone, proj=%q err=%v", proj, err)
	}
	// Structured host clones are subject to the same allowlist.
	if _, _, err := resolveCloneTarget(CloneRepoOptions{
		Host:  "unknown.example.com",
		Owner: "team",
		Repo:  "repo",
	}); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected structured unknown host rejection, got %v", err)
	}
}

func TestResolveStructuredCloneTarget(t *testing.T) {
	u, proj, err := resolveCloneTarget(CloneRepoOptions{
		Provider: "github",
		Owner:    "hsz1273327",
		Repo:     "openkatsura",
	})
	if err != nil {
		t.Fatalf("resolveCloneTarget(github): %v", err)
	}
	if u != "https://github.com/hsz1273327/openkatsura.git" || proj != "github.com/hsz1273327/openkatsura" {
		t.Fatalf("unexpected github target: url=%q proj=%q", u, proj)
	}

	uSSH, projSSH, err := resolveCloneTarget(CloneRepoOptions{
		Provider:    "mygitea",
		Owner:       "team",
		Repo:        "app",
		Protocol:    "ssh",
		HostAliases: map[string]string{"mygitea": "gitea.internal.example.com:2222"},
	})
	if err != nil {
		t.Fatalf("resolveCloneTarget(custom alias): %v", err)
	}
	if uSSH != "ssh://git@gitea.internal.example.com:2222/team/app.git" || projSSH != "gitea.internal.example.com/team/app" {
		t.Fatalf("unexpected custom alias target: url=%q proj=%q", uSSH, projSSH)
	}

	if _, _, err := resolveCloneTarget(CloneRepoOptions{Provider: "unknown", Owner: "org", Repo: "repo"}); err == nil {
		t.Fatal("expected unknown provider to fail")
	}
	if _, _, err := resolveCloneTarget(CloneRepoOptions{Provider: "github", Owner: "-evil", Repo: "repo"}); err == nil {
		t.Fatal("expected leading-dash owner to fail")
	}
}

func TestCloneRepoValidationAndAllowlist(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "github.com", "org", "existing")
	if err := os.MkdirAll(existing, 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
	})
	defer mgr.Shutdown()

	// Disallowed project outside allowlist must be rejected
	if _, err := mgr.CloneRepo(context.Background(), "https://github.com/other/repo.git", "", 0, 0); err == nil || !strings.Contains(err.Error(), "allowed_projects") {
		t.Fatalf("expected allowlist rejection, got: %v", err)
	}

	// Structured URL-free call for existing repository must be rejected cleanly
	if _, err := mgr.CloneRepoWithOptions(context.Background(), CloneRepoOptions{
		Provider: "github",
		Owner:    "org",
		Repo:     "existing",
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already exists rejection for structured clone, got: %v", err)
	}

	// Pre-existing per-target lock file must reject concurrent clone fast
	lockPath := filepath.Join(root, "github.com", "org", "locked.clone.lock")
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(lockPath) }()
	if _, err := mgr.CloneRepo(context.Background(), "https://github.com/org/locked.git", "", 0, 0); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("expected concurrent clone lock rejection, got: %v", err)
	}

	// Invalid branch flag injection must be rejected
	if _, err := mgr.CloneRepo(context.Background(), "https://github.com/org/newrepo.git", "--upload-pack=evil", 0, 0); err == nil {
		t.Fatal("expected option-like branch name to be rejected")
	}

	// Negative depth must be rejected
	if _, err := mgr.CloneRepo(context.Background(), "https://github.com/org/newrepo.git", "main", -1, 0); err == nil {
		t.Fatal("expected negative depth to be rejected")
	}
}

func TestCloneRepoBackgroundEnforcesAllowedProjectsBeforeStartingTask(t *testing.T) {
	root := t.TempDir()
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/allowed/repo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	out := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), out, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 5,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	_, err = mgr.CloneRepoWithOptions(context.Background(), CloneRepoOptions{
		URL:        "https://github.com/forbidden/repo.git",
		Background: true,
	})
	if err == nil || !strings.Contains(err.Error(), "not in allowed_projects") {
		t.Fatalf("expected allowed_projects rejection for background clone, got: %v", err)
	}
	if tasks := mgr.ListBG(); len(tasks) != 0 {
		t.Fatalf("expected zero background tasks created on rejected clone, got %d", len(tasks))
	}
}

func TestCloneRepoStaleLockSelfHealing(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "github.com", "org", "existing")
	if err := os.MkdirAll(existing, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Direct acquireCloneLock: fresh lock blocks, stale lock self-heals and updates mtime.
	lockFile := filepath.Join(root, "github.com", "org", "stale-direct.clone.lock")
	if err := os.WriteFile(lockFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireCloneLock(lockFile, "github.com/org/stale-direct", time.Hour); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("expected fresh lock to reject acquireCloneLock, got: %v", err)
	}

	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(lockFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	token, err := acquireCloneLock(lockFile, "github.com/org/stale-direct", time.Hour)
	if err != nil {
		t.Fatalf("expected stale lock to self-heal, got: %v", err)
	}
	if token == "" {
		t.Fatalf("expected non-empty lock ownership token")
	}
	info, err := os.Stat(lockFile)
	if err != nil {
		t.Fatalf("expected healed lock file to exist: %v", err)
	}
	if time.Since(info.ModTime()) > 30*time.Second {
		t.Fatalf("expected healed lock file to have fresh mtime, got %v", info.ModTime())
	}
	// Wrong token must NOT remove another owner's lock file.
	releaseCloneLock(lockFile, "wrong-token")
	if _, statErr := os.Stat(lockFile); statErr != nil {
		t.Fatalf("releaseCloneLock with wrong token removed lock file: %v", statErr)
	}
	// Correct token removes the lock file.
	releaseCloneLock(lockFile, token)
	if _, statErr := os.Stat(lockFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected releaseCloneLock with matching token to remove lock file, got: %v", statErr)
	}

	// 2. End-to-end CloneRepoWithOptions: stale .clone.lock older than MaxBGTimeout is cleaned up
	// so the clone proceeds past lock acquisition (reaching the existing-repo check) and cleans up the lock.
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		MaxBGTimeout:       time.Hour,
	})
	defer mgr.Shutdown()

	existingLock := existing + ".clone.lock"
	if err := os.WriteFile(existingLock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(existingLock, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CloneRepoWithOptions(context.Background(), CloneRepoOptions{
		Provider: "github",
		Owner:    "org",
		Repo:     "existing",
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected stale lock to self-heal and reach 'already exists', got: %v", err)
	}
	if _, statErr := os.Stat(existingLock); !os.IsNotExist(statErr) {
		t.Fatalf("expected healed lock file to be removed on return, statErr=%v", statErr)
	}
}

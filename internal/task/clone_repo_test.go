package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		{"http://gitea.example.com:3000/team/service.git", "gitea.example.com", "team", "service", "gitea.example.com/team/service"},
		{"ssh://git@gitea.example.com:2222/team/service.git", "gitea.example.com", "team", "service", "gitea.example.com/team/service"},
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
	}
	for _, raw := range invalid {
		if _, _, _, _, err := parseCanonicalCloneURL(raw); err == nil {
			t.Errorf("expected parseCanonicalCloneURL(%q) to fail", raw)
		}
	}
}

func TestCloneRepoValidationAndAllowlist(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "github.com", "org", "existing")
	if err := os.MkdirAll(existing, 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, []string{"github.com/org"})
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

	// Existing target repository must be rejected
	if _, err := mgr.CloneRepo(context.Background(), "https://github.com/org/existing.git", "", 0, 0); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already exists rejection, got: %v", err)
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

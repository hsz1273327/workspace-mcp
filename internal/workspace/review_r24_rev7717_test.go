package workspace

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestPathGuardOpenAndExportRejectGitInProjectSlot(t *testing.T) {
	ws := t.TempDir()
	outbox := t.TempDir()
	gitDir := filepath.Join(ws, "github.com", "org", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	if f, _, err := guard.Open("github.com/org/.git/config"); err == nil {
		_ = f.Close()
		t.Fatalf("expected PathGuard.Open to reject github.com/org/.git/config")
	}
	if _, err := svc.ExportAsset(outbox, "github.com/org/.git/config", "leak.txt", 1024, true); err == nil {
		t.Fatalf("expected ExportAsset to reject github.com/org/.git/config")
	}
}

func TestAssetsDepthThreeInboxAndOutboxRoundTrip(t *testing.T) {
	ws := t.TempDir()
	inbox := t.TempDir()
	outbox := t.TempDir()
	repo := filepath.Join(ws, "github.com", "org", "repo")
	if err := os.MkdirAll(filepath.Join(repo, "assets"), 0o755); err != nil {
		t.Fatalf("mkdir repo assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "assets", "sprite.txt"), []byte("hello-depth-3"), 0o644); err != nil {
		t.Fatalf("write sprite: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(inbox, "a", "b"), 0o755); err != nil {
		t.Fatalf("mkdir inbox a/b: %v", err)
	}
	if err := os.WriteFile(filepath.Join(inbox, "a", "b", "c.txt"), []byte("from-inbox"), 0o644); err != nil {
		t.Fatalf("write inbox file: %v", err)
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	if _, err := svc.ImportAsset(inbox, "a/b/c.txt", "github.com/org/repo/assets/from-inbox.txt", 1024, true); err != nil {
		t.Fatalf("ImportAsset depth-3 inbox source failed: %v", err)
	}
	if _, err := svc.ExportAsset(outbox, "github.com/org/repo/assets/sprite.txt", "a/b/c.txt", 1024, true); err != nil {
		t.Fatalf("ExportAsset depth-3 outbox dest failed: %v", err)
	}
	if _, err := svc.ImportAssetFromShared(inbox, outbox, "outbox/a/b/c.txt", "github.com/org/repo/assets/roundtrip.txt", 1024, true); err != nil {
		t.Fatalf("ImportAssetFromShared depth-3 outbox round-trip failed: %v", err)
	}
}

func TestGitStatus_RejectsSwapBeforeReturningStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell shim test runs on unix")
	}
	ws := t.TempDir()
	outside := t.TempDir()
	repo := filepath.Join(ws, "github.com", "org", "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir repo/.git: %v", err)
	}
	binDir := t.TempDir()
	gitShim := filepath.Join(binDir, "git")
	script := "#!/bin/sh\necho 'SENSITIVE-OUTSIDE-STDERR' >&2\nexit 128\n"
	if err := os.WriteFile(gitShim, []byte(script), 0o755); err != nil {
		t.Fatalf("write git shim: %v", err)
	}
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)

	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	t.Cleanup(func() { beforeGitStatusExecHook = nil })
	beforeGitStatusExecHook = func() {
		moved := filepath.Join(ws, "github.com", "org", "repo-moved")
		_ = os.Rename(repo, moved)
		_ = os.Symlink(outside, repo)
	}

	_, err = svc.GitStatus(context.Background(), "github.com/org/repo")
	if err == nil {
		t.Fatalf("expected pin verification error after swap")
	}
	if strings.Contains(err.Error(), "SENSITIVE-OUTSIDE-STDERR") {
		t.Fatalf("leaked stderr from swapped directory: %v", err)
	}
}

func TestListDir_SkipsGitRegularFileEvenWithHidden(t *testing.T) {
	ws := t.TempDir()
	repo := filepath.Join(ws, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git"), []byte("gitdir: ../.git/worktrees/w1\n"), 0o644); err != nil {
		t.Fatalf("write .git file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "visible.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("write visible: %v", err)
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	res, err := svc.ListDir("github.com/org/repo", 2, true, 100)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	for _, e := range res.Entries {
		if strings.EqualFold(e.Name, ".git") {
			t.Fatalf("expected .git regular file to be skipped, got entry: %+v", e)
		}
	}
}

func TestListWorkspaces_IgnoresSymlinkedHostOrOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	ws := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "org", "secretrepo"), 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, "github.com")); err != nil {
		t.Fatalf("symlink host: %v", err)
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	list, err := svc.ListWorkspaces()
	if err != nil {
		t.Fatalf("ListWorkspaces: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected symlinked host dir to be ignored, got: %+v", list)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSyncInbox_RejectsOversizedResponse(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		wantHTTP   string
	}{
		{name: "200 OK", statusCode: http.StatusOK, wantHTTP: "HTTP 200"},
		{name: "500 Internal Server Error", statusCode: http.StatusInternalServerError, wantHTTP: "HTTP 500"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tc.statusCode,
						Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), maxSyncRespBytes+64))),
						Header:     make(http.Header),
					}, nil
				}),
			}
			_, err := SyncInbox(context.Background(), SyncInboxOptions{
				URL:        "http://127.0.0.1:1/sync/copy",
				StatusURL:  "http://127.0.0.1:1/job/status",
				JobID:      1,
				HTTPClient: client,
			})
			wantPrefix := "inbox sync failed with " + tc.wantHTTP + ": response exceeded"
			if err == nil || !strings.HasPrefix(err.Error(), wantPrefix) {
				t.Fatalf("expected oversized response error starting with %q, got: %v", wantPrefix, err)
			}
		})
	}
}

func TestTruncateUTF8Bytes_PreservesRuneBoundary(t *testing.T) {
	// "ab" (2 bytes) + "中" (3 bytes) = 5 bytes; cutting at 4 must return "ab", not invalid UTF-8.
	got := truncateUTF8Bytes([]byte("ab中"), 4)
	if got != "ab" || !utf8.ValidString(got) {
		t.Fatalf("expected valid truncated string %q, got %q", "ab", got)
	}
}

func TestExportAsset_RejectsHiddenProjectSegment(t *testing.T) {
	ws := t.TempDir()
	outbox := t.TempDir()
	hiddenRepo := filepath.Join(ws, "github.com", ".hidden", "repo")
	if err := os.MkdirAll(hiddenRepo, 0o755); err != nil {
		t.Fatalf("mkdir hidden repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hiddenRepo, "secret.txt"), []byte("nope"), 0o644); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	if _, err := svc.ExportAsset(outbox, "github.com/.hidden/repo/secret.txt", "leak.txt", 1024, true); err == nil || !strings.Contains(err.Error(), "hidden dot-prefixed") {
		t.Fatalf("expected ExportAsset to reject hidden owner segment with 'hidden dot-prefixed', got: %v", err)
	}
}

func TestCommitStagedPatches_RollsBackOnFailure(t *testing.T) {
	dir := t.TempDir()
	root, err := security.OpenSafeOSRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeOSRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// First patch creates created.txt; second patch attempts to delete missing.txt and fails,
	// triggering rollback which must remove created.txt cleanly.
	staged := []stagedFilePatch{
		{relPath: "created.txt", op: patchOpCreate, origMode: 0o644, newBytes: []byte("temp")},
		{relPath: "missing.txt", op: patchOpDelete},
	}
	if err := commitStagedPatches(root, staged); err == nil {
		t.Fatalf("expected commitStagedPatches to fail on missing delete target")
	}
	if _, err := os.Stat(filepath.Join(dir, "created.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected created.txt to be rolled back, stat err=%v", err)
	}
}

func TestListDirAndSearch_RegularDepNamedFilesVisibleWhileGitFileSkipped(t *testing.T) {
	ws := t.TempDir()
	repo := filepath.Join(ws, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	regularNames := []string{"vendor", "node_modules", ".venv"}
	for _, name := range regularNames {
		if err := os.WriteFile(filepath.Join(repo, name), []byte("NEEDLE-DEP-FILE\n"), 0o644); err != nil {
			t.Fatalf("write %s file: %v", name, err)
		}
	}
	// Regular .git pointer file (linked worktree style) containing the search needle.
	if err := os.WriteFile(filepath.Join(repo, ".git"), []byte("gitdir: ../.git/worktrees/w1\nNEEDLE-DEP-FILE\n"), 0o644); err != nil {
		t.Fatalf("write .git file: %v", err)
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	res, err := svc.ListDir("github.com/org/repo", 2, true, 100)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	seenFiles := make(map[string]bool, len(res.Entries))
	for _, e := range res.Entries {
		if strings.EqualFold(e.Name, ".git") {
			t.Fatalf("expected regular .git file to be skipped, got entry: %+v", e)
		}
		if e.Type == "file" {
			seenFiles[e.Name] = true
		}
	}
	for _, name := range regularNames {
		if !seenFiles[name] {
			t.Fatalf("expected regular file named %q to remain visible in ListDir, got: %+v", name, res.Entries)
		}
	}

	matches, err := svc.SearchCode("github.com/org/repo", "NEEDLE-DEP-FILE", 10)
	if err != nil {
		t.Fatalf("SearchCode: %v", err)
	}
	matchedFiles := make(map[string]bool, len(matches))
	for _, m := range matches {
		if strings.EqualFold(filepath.Base(m.File), ".git") {
			t.Fatalf("expected regular .git file to be omitted from SearchCode, got match: %+v", m)
		}
		matchedFiles[m.File] = true
	}
	for _, name := range regularNames {
		wantFile := "github.com/org/repo/" + name
		if !matchedFiles[wantFile] {
			t.Fatalf("expected regular file %q to be searchable, got: %+v", wantFile, matches)
		}
	}
}

func TestListDir_GitSymlinkSkipped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	ws := t.TempDir()
	repo := filepath.Join(ws, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.Symlink(filepath.Join(ws, "nonexistent"), filepath.Join(repo, ".git")); err != nil {
		t.Fatalf("symlink .git: %v", err)
	}
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	res, err := svc.ListDir("github.com/org/repo", 2, true, 100)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	for _, e := range res.Entries {
		if strings.EqualFold(e.Name, ".git") {
			t.Fatalf("expected .git symlink to be skipped, got entry: %+v", e)
		}
	}
}

func TestCommitStagedPatches_RollsBackModifyAndDeleteOnFailure(t *testing.T) {
	dir := t.TempDir()
	origMod := []byte("original-modify-content")
	origDel := []byte("original-delete-content")
	if err := os.WriteFile(filepath.Join(dir, "mod.txt"), origMod, 0o644); err != nil {
		t.Fatalf("write mod.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "del.txt"), origDel, 0o644); err != nil {
		t.Fatalf("write del.txt: %v", err)
	}
	root, err := security.OpenSafeOSRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeOSRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	staged := []stagedFilePatch{
		{relPath: "mod.txt", op: patchOpModify, origBytes: origMod, origMode: 0o644, newBytes: []byte("updated")},
		{relPath: "del.txt", op: patchOpDelete, origBytes: origDel, origMode: 0o644},
		{relPath: "missing.txt", op: patchOpDelete},
	}
	if err := commitStagedPatches(root, staged); err == nil {
		t.Fatalf("expected commitStagedPatches to fail on missing delete target")
	}
	gotMod, err := os.ReadFile(filepath.Join(dir, "mod.txt"))
	if err != nil || !bytes.Equal(gotMod, origMod) {
		t.Fatalf("expected mod.txt restored to %q, got %q (err=%v)", origMod, gotMod, err)
	}
	gotDel, err := os.ReadFile(filepath.Join(dir, "del.txt"))
	if err != nil || !bytes.Equal(gotDel, origDel) {
		t.Fatalf("expected del.txt restored to %q, got %q (err=%v)", origDel, gotDel, err)
	}
}

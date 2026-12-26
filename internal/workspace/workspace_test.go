package workspace

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestWorkspaceListReadSearchAndGitStatus(t *testing.T) {
	root := t.TempDir()
	ghAlpha := filepath.Join(root, "github.com", "org", "alpha")
	giteaAlpha := filepath.Join(root, "gitea.example.com", "team", "alpha")

	if err := os.MkdirAll(filepath.Join(ghAlpha, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ghAlpha, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(giteaAlpha, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ghAlpha, ".devcontainer", "devcontainer.json"), []byte(`{"name":"alpha"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ghAlpha, "main.go"), []byte("package main\n\nfunc Hello() string {\n\treturn \"workspace-mcp\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ghAlpha, "sub", "nested.txt"), []byte("nested\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	list, err := svc.ListWorkspaces()
	if err != nil {
		t.Fatalf("ListWorkspaces: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 workspaces across hosts, got %d (%+v)", len(list), list)
	}
	if list[0].Name != "gitea.example.com/team/alpha" || list[0].Host != "gitea.example.com" || list[0].Owner != "team" || list[0].Repo != "alpha" {
		t.Errorf("unexpected first workspace: %+v", list[0])
	}
	if list[1].Name != "github.com/org/alpha" || !list[1].HasDevContainer {
		t.Errorf("expected github.com/org/alpha with devcontainer, got %+v", list[1])
	}
	if list[0].Alias == "" || list[1].Alias == "" || list[0].Alias == list[1].Alias {
		t.Fatalf("expected distinct non-empty dot-free aliases, got %q and %q", list[0].Alias, list[1].Alias)
	}
	if strings.Contains(list[0].Alias, ".") || strings.Contains(list[1].Alias, ".") {
		t.Fatalf("aliases must not contain dots: %q, %q", list[0].Alias, list[1].Alias)
	}

	alphaAlias := list[1].Alias

	// ReadFile works with both canonical path and dot-free alias
	readRes, err := svc.ReadFile(alphaAlias+"/main.go", 3, 2)
	if err != nil {
		t.Fatalf("ReadFile via alias: %v", err)
	}
	if readRes.StartLine != 3 || readRes.EndLine != 4 || !readRes.Truncated {
		t.Errorf("unexpected ReadFileResult: %+v", readRes)
	}
	if !strings.Contains(readRes.Content, "func Hello()") {
		t.Errorf("unexpected ReadFile content: %q", readRes.Content)
	}

	// ListDir via alias: depth=1, hidden excluded
	dirRes, err := svc.ListDir(alphaAlias, 1, false, 50)
	if err != nil {
		t.Fatalf("ListDir(depth=1): %v", err)
	}
	if dirRes.Project != "github.com/org/alpha" || dirRes.Alias != alphaAlias {
		t.Fatalf("unexpected ListDir project/alias: %+v", dirRes)
	}
	for _, e := range dirRes.Entries {
		if strings.HasPrefix(e.Name, ".") {
			t.Fatalf("expected hidden entry %q to be excluded when includeHidden=false", e.Name)
		}
		if e.Path == "sub/nested.txt" {
			t.Fatalf("expected depth=1 not to include nested entry %q", e.Path)
		}
	}

	// ListDir with depth=2 and includeHidden=true
	dirDeep, err := svc.ListDir(alphaAlias, 2, true, 50)
	if err != nil {
		t.Fatalf("ListDir(depth=2, hidden=true): %v", err)
	}
	foundNested := false
	foundHidden := false
	for _, e := range dirDeep.Entries {
		if e.Path == "sub/nested.txt" {
			foundNested = true
			if e.Size != int64(len("nested\n")) {
				t.Fatalf("expected sub/nested.txt size=%d, got %d", len("nested\n"), e.Size)
			}
		}
		if e.Path == ".devcontainer" {
			foundHidden = true
		}
	}
	if !foundNested || !foundHidden {
		t.Fatalf("expected nested and hidden entries in depth=2 listing, got: %+v", dirDeep.Entries)
	}

	hugePath := filepath.Join(ghAlpha, "huge.bin")
	if err := os.WriteFile(hugePath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(hugePath, maxReadSourceFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReadFile("github.com/org/alpha/huge.bin", 1, 10); err == nil {
		t.Fatal("expected oversized file to be rejected by ReadFile")
	}

	matches, err := svc.SearchCode(alphaAlias, `workspace-mcp`, 10)
	if err != nil {
		t.Fatalf("SearchCode via alias: %v", err)
	}
	if len(matches) != 1 || matches[0].Line != 4 {
		t.Fatalf("unexpected SearchCode matches: %+v", matches)
	}

	if _, err := exec.LookPath("git"); err == nil {
		initCmd := exec.Command("git", "-C", ghAlpha, "init")
		if out, initErr := initCmd.CombinedOutput(); initErr != nil {
			t.Fatalf("git init failed: %v (%s)", initErr, string(out))
		}
		st, err := svc.GitStatus(context.Background(), alphaAlias)
		if err != nil {
			t.Fatalf("GitStatus via alias: %v", err)
		}
		if st.Clean || len(st.Entries) == 0 {
			t.Errorf("expected untracked files in git status, got %+v", st)
		}
	}
}

func TestSearchCodeIncludesHiddenAndGitignoredExcludesSkippedDirs(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "search-parity")
	for rel, body := range map[string]string{
		".gitignore":                "ignored.txt\n",
		"ignored.txt":               "NEEDLE_PARITY ignored\n",
		".github/workflows/ci.yml":  "NEEDLE_PARITY hidden\n",
		".git/config":               "NEEDLE_PARITY git\n",
		"node_modules/pkg/index.js": "NEEDLE_PARITY nodemod\n",
		"vendor/pkg/lib.go":         "NEEDLE_PARITY vendor\n",
		".venv/lib/site.py":         "NEEDLE_PARITY venv\n",
	} {
		p := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/org/search-parity"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	matches, err := svc.SearchCode("github.com/org/search-parity", "NEEDLE_PARITY", 50)
	if err != nil {
		t.Fatalf("SearchCode: %v", err)
	}
	found := make(map[string]bool, len(matches))
	for _, m := range matches {
		found[m.File] = true
	}
	for _, want := range []string{
		"github.com/org/search-parity/ignored.txt",
		"github.com/org/search-parity/.github/workflows/ci.yml",
	} {
		if !found[want] {
			t.Fatalf("expected SearchCode to find %q, got matches: %+v", want, matches)
		}
	}
	for _, forbid := range []string{
		"github.com/org/search-parity/.git/config",
		"github.com/org/search-parity/node_modules/pkg/index.js",
		"github.com/org/search-parity/vendor/pkg/lib.go",
		"github.com/org/search-parity/.venv/lib/site.py",
	} {
		if found[forbid] {
			t.Fatalf("expected SearchCode to exclude %q, got matches: %+v", forbid, matches)
		}
	}
}

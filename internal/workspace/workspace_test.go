package workspace

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestWorkspaceListReadSearchAndGitStatus(t *testing.T) {
	root := t.TempDir()
	ghAlpha := filepath.Join(root, "github.com", "org", "alpha")
	giteaAlpha := filepath.Join(root, "gitea.example.com", "team", "alpha")

	if err := os.MkdirAll(filepath.Join(ghAlpha, ".devcontainer"), 0o755); err != nil {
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

	guard, err := security.NewPathGuard(root, nil)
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

	readRes, err := svc.ReadFile("github.com/org/alpha/main.go", 3, 2)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if readRes.StartLine != 3 || readRes.EndLine != 4 || !readRes.Truncated {
		t.Errorf("unexpected ReadFileResult: %+v", readRes)
	}
	if !strings.Contains(readRes.Content, "func Hello()") {
		t.Errorf("unexpected ReadFile content: %q", readRes.Content)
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

	matches, err := svc.SearchCode("github.com/org/alpha", `workspace-mcp`, 10)
	if err != nil {
		t.Fatalf("SearchCode: %v", err)
	}
	if len(matches) != 1 || matches[0].Line != 4 {
		t.Fatalf("unexpected SearchCode matches: %+v", matches)
	}

	if _, err := exec.LookPath("git"); err == nil {
		initCmd := exec.Command("git", "-C", ghAlpha, "init")
		if out, initErr := initCmd.CombinedOutput(); initErr != nil {
			t.Fatalf("git init failed: %v (%s)", initErr, string(out))
		}
		st, err := svc.GitStatus(context.Background(), "github.com/org/alpha")
		if err != nil {
			t.Fatalf("GitStatus: %v", err)
		}
		if st.Clean || len(st.Entries) == 0 {
			t.Errorf("expected untracked files in git status, got %+v", st)
		}
	}
}

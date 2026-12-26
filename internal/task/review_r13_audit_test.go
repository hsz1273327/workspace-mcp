package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestDetectForbiddenShellCLI_SubstitutionExecutorsAndInterpreters(t *testing.T) {
	blockedCases := []struct {
		name   string
		script string
		want   string
	}{
		{"find_exec_gh", `find . -exec gh auth status \;`, "gh"},
		{"find_execdir_tea", `find /tmp -maxdepth 1 -execdir /usr/bin/tea pulls {} +`, "tea"},
		{"find_ok_nested_sh", `find . -ok sh -c 'gh api repos/o/r' \;`, "gh"},
		{"busybox_sh_c", `busybox sh -c 'gh api repos/o/r'`, "gh"},
		{"busybox_direct_gh", `/bin/busybox gh auth status`, "gh"},
		{"toybox_sh_c", `toybox sh -c 'tea issues list'`, "tea"},
		{"python3_subprocess_list", `python3 -c 'import subprocess; subprocess.run(["gh", "auth", "status"])'`, "gh"},
		{"python3_os_system", `python3 -c 'import os; os.system("gh pr list")'`, "gh"},
		{"awk_system_gh", `awk 'BEGIN{system("gh auth status")}'`, "gh"},
		{"perl_exec_gh", `perl -e 'system("gh", "pr", "list")'`, "gh"},
		{"node_execsync_tea", `node -e 'require("child_process").execSync("tea pulls list")'`, "tea"},
		{"ruby_system_gh", `ruby -e 'system("gh auth status")'`, "gh"},
	}
	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			got, blocked := detectForbiddenShellCLI(tc.script)
			if !blocked {
				t.Fatalf("expected %q to be blocked, but it was allowed", tc.script)
			}
			if got != tc.want {
				t.Fatalf("expected forbidden=%q for %q, got %q", tc.want, tc.script, got)
			}
		})
	}

	allowedCases := []string{
		`python3 -c 'print("gh")'`,
		`python3 -c 'import json; print(json.dumps({"tea": 1}))'`,
		`find . -exec echo gh \;`,
		`awk '{print $1}' README.md`,
		`node -e 'console.log("gh")'`,
	}
	for _, script := range allowedCases {
		if got, blocked := detectForbiddenShellCLI(script); blocked {
			t.Fatalf("expected benign command %q to be allowed, got blocked (%q)", script, got)
		}
	}
}

func TestIsRecognizedTestCommand_RejectsForgedNoOps(t *testing.T) {
	for _, bad := range []string{
		`echo go test`,
		`printf pytest`,
		`true; # pytest`,
		`echo "cargo test"`,
		`echo 'go test -race ./...' && true`,
		`make -n test`,
		`just --dry-run test`,
	} {
		if isRecognizedTestCommand(bad) {
			t.Fatalf("expected forged/non-executing command %q to be rejected", bad)
		}
	}

	for _, good := range []string{
		`go test -race -count=1 ./...`,
		`GOOS=linux go vet ./...`,
		"set -euo pipefail\ngofmt -l .\ngo test -race ./...",
		`npm run test:unit`,
		`python3 -m unittest discover`,
		`bash -c 'go test ./...'`,
		`make test`,
	} {
		if !isRecognizedTestCommand(good) {
			t.Fatalf("expected legitimate test command %q to be recognized", good)
		}
	}
}

func TestForgeWorkflowListActions_RejectNegativeLimit(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/o/r"
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(proj)), 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, nil, nil, Limits{})
	ctx := context.Background()

	for _, action := range []string{"pr_list", "run_list", "release_list"} {
		t.Run(action, func(t *testing.T) {
			_, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
				Action:  action,
				WorkDir: proj,
				Limit:   -1,
			})
			if err == nil || !strings.Contains(err.Error(), "invalid limit") {
				t.Fatalf("expected invalid limit error for %s with limit=-1, got %v", action, err)
			}
		})
	}
}

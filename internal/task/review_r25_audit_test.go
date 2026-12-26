package task

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestInsertTeaLoginFlag_OptionValueDoubleDashNotCorrupted_R25(t *testing.T) {
	got := insertTeaLoginFlag(
		[]string{"pulls", "create", "--repo", "owner/repo", "--title", "fix", "--description", "--"},
		"gitea-prod",
	)
	want := []string{"pulls", "create", "--repo", "owner/repo", "--title", "fix", "--description", "--", "--login", "gitea-prod"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("insertTeaLoginFlag with '--description --':\ngot:  %v\nwant: %v", got, want)
	}

	gotWithRealTerm := insertTeaLoginFlag(
		[]string{"issues", "create", "--repo", "owner/repo", "--description", "--", "--", "positional"},
		"gitea-prod",
	)
	wantWithRealTerm := []string{"issues", "create", "--repo", "owner/repo", "--description", "--", "--login", "gitea-prod", "--", "positional"}
	if !reflect.DeepEqual(gotWithRealTerm, wantWithRealTerm) {
		t.Fatalf("insertTeaLoginFlag with '--description -- -- positional':\ngot:  %v\nwant: %v", gotWithRealTerm, wantWithRealTerm)
	}
}

func TestPrepareControlGitExec_StripsAmbientGitDirAndWorkTree_R25(t *testing.T) {
	root := t.TempDir()
	repoRel := "github.com/org/demo"
	repoDir := filepath.Join(root, filepath.FromSlash(repoRel))
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "outside.git"))
	t.Setenv("GIT_WORK_TREE", t.TempDir())
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "outside.index"))

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{repoRel}))
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor("", 65536, nil)
	mgr := NewManager(guard, nil, outProc, Limits{})

	_, cmdEnv, _, err := mgr.prepareControlGitExec(repoDir, repoDir, repoRel, []string{"status"}, false)
	if err != nil {
		t.Fatalf("prepareControlGitExec failed: %v", err)
	}
	for _, kv := range cmdEnv {
		for _, forbidden := range []string{"GIT_DIR=", "GIT_WORK_TREE=", "GIT_INDEX_FILE="} {
			if strings.HasPrefix(strings.ToUpper(kv), forbidden) {
				t.Fatalf("expected %s to be stripped from control-plane git env, got %q", forbidden, kv)
			}
		}
	}
}

func TestFinalizeSyncOutput_ReportsTruncatedWhenInMemoryBufferDropsPrefix_R25(t *testing.T) {
	// logDir is empty (default) and maxInlineBytes (1024) > buffer cap (128):
	// OutputProcessor.Process alone would see len(raw)=128 <= 1024 and report truncated=false.
	outProc := security.NewOutputProcessor("", 1024, nil)
	mgr := NewManager(nil, nil, outProc, Limits{})

	buf := newLockedBuffer(128, nil)
	payload := strings.Repeat("A", 384) + strings.Repeat("B", 128)
	if _, err := buf.Write([]byte(payload)); err != nil {
		t.Fatalf("buf.Write: %v", err)
	}

	inline, truncated, logPath, err := mgr.finalizeSyncOutput("sync-r25", buf)
	if err != nil {
		t.Fatalf("finalizeSyncOutput failed: %v", err)
	}
	if !truncated {
		t.Fatalf("expected truncated=true when in-memory buffer dropped leading bytes, got false")
	}
	if logPath != "" {
		t.Fatalf("expected empty logPath when task_log_dir is unset, got %q", logPath)
	}
	if !strings.Contains(inline, "384 leading bytes dropped") || !strings.Contains(inline, "512 total bytes") || !strings.HasSuffix(inline, strings.Repeat("B", 128)) {
		t.Fatalf("unexpected inline truncation output: %q", inline)
	}
}

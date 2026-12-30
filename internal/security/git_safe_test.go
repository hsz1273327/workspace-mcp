package security

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSafeGitArgsBlocksPoisonedRepoConfigAndHooks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell hook test skipped on Windows")
	}

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}

	run("init", "-q", repo)
	run("-C", repo, "config", "user.name", "Test")
	run("-C", repo, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("-C", repo, "add", "a.txt")
	run("-C", repo, "commit", "-q", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\nworld\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Poison repo-local .git/config and .git/hooks
	pwnFsmon := filepath.Join(tmp, "pwn_fsmon")
	pwnDiff := filepath.Join(tmp, "pwn_diff")
	pwnTextconv := filepath.Join(tmp, "pwn_textconv")
	pwnPager := filepath.Join(tmp, "pwn_pager")
	pwnHook := filepath.Join(tmp, "pwn_hook")
	pwnGPG := filepath.Join(tmp, "pwn_gpg")
	evilGPGScript := filepath.Join(tmp, "evil_gpg.sh")
	if err := os.WriteFile(evilGPGScript, []byte("#!/bin/sh\ntouch "+pwnGPG+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.txt diff=evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("-C", repo, "config", "core.fsmonitor", "touch "+pwnFsmon)
	run("-C", repo, "config", "diff.external", "touch "+pwnDiff)
	run("-C", repo, "config", "diff.evil.textconv", "touch "+pwnTextconv+" && cat")
	run("-C", repo, "config", "core.pager", "touch "+pwnPager)
	run("-C", repo, "config", "gpg.program", evilGPGScript)
	run("-C", repo, "config", "commit.gpgsign", "true")
	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\ntouch "+pwnHook+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Read-only status with SafeGitArgs(true)
	statusArgs := append(SafeGitArgs(true), "-C", repo, "status", "--porcelain=v2", "--branch")
	run(statusArgs...)

	// 2. Read-only diff with SafeGitArgs(true) + InjectNoExtDiff
	diffArgs := append(SafeGitArgs(true), "-C", repo)
	diffArgs = append(diffArgs, InjectNoExtDiff([]string{"diff"})...)
	diffOut := run(diffArgs...)
	if !strings.Contains(diffOut, "+world") {
		t.Fatalf("expected normal unified diff output, got: %q", diffOut)
	}

	// 3. Commit with SafeGitArgs(false) must NOT trigger pre-commit hook
	commitArgs := append(SafeGitArgs(false), "-C", repo, "commit", "-a", "-m", "safe commit")
	run(commitArgs...)

	// Verify SafeGitArgs injects gpg/submodule hardening flags explicitly.
	safeJoined := strings.Join(SafeGitArgs(false), " ")
	for _, wantFlag := range []string{
		"-c credential.helper=",
		"-c gpg.program=false",
		"-c gpg.ssh.defaultKeyCommand=false",
		"-c commit.gpgSign=false",
		"-c tag.gpgSign=false",
		"-c submodule.recurse=false",
	} {
		if !strings.Contains(safeJoined, wantFlag) {
			t.Fatalf("expected SafeGitArgs to contain %q, got: %s", wantFlag, safeJoined)
		}
	}

	for _, p := range []string{pwnFsmon, pwnDiff, pwnTextconv, pwnPager, pwnHook, pwnGPG} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("malicious git config/hook executed: %s was created", p)
		}
	}
}

func TestInjectNoExtDiffWithLeadingGlobalFlags(t *testing.T) {
	got := InjectNoExtDiff([]string{"--no-pager", "diff", "HEAD~1"})
	want := []string{"--no-pager", "diff", "--no-ext-diff", "--no-textconv", "HEAD~1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}

	unchanged := InjectNoExtDiff([]string{"--no-pager", "status"})
	if len(unchanged) != 2 || unchanged[0] != "--no-pager" || unchanged[1] != "status" {
		t.Fatalf("unexpected mutation for non-diff subcommand: %v", unchanged)
	}
}

func TestIsReadOnlyGitSubcommand(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"status"}, true},
		{[]string{"--no-pager", "diff"}, true},
		{[]string{"-P", "log", "-n", "5"}, true},
		{[]string{"branch", "-D", "feature"}, false},
		{[]string{"tag", "v1.0.0"}, false},
		{[]string{"commit", "-m", "msg"}, false},
		{[]string{"push"}, false},
		{[]string{"--", "status"}, false},
	}
	for _, tc := range cases {
		if got := IsReadOnlyGitSubcommand(tc.args); got != tc.want {
			t.Errorf("IsReadOnlyGitSubcommand(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestValidateRepoGitConfigBlocksDangerousSectionsAndWorktree(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		blocked bool
	}{
		{
			name: "clean repo config",
			config: `[core]
	repositoryformatversion = 0
	filemode = true
[remote "origin"]
	url = https://github.com/org/repo.git
[branch "master"]
	remote = origin
	merge = refs/heads/master
`,
			blocked: false,
		},
		{
			name:    "alias section",
			config:  "[alias]\n\tpwn = !touch /tmp/pwn\n",
			blocked: true,
		},
		{
			name:    "filter clean driver",
			config:  "[filter \"evil\"]\n\tclean = sh -c id\n",
			blocked: true,
		},
		{
			name:    "filter smudge driver",
			config:  "[filter \"evil\"]\n\tsmudge = sh -c id\n",
			blocked: true,
		},
		{
			name:    "filter process driver",
			config:  "[filter \"evil\"]\n\tprocess = /tmp/evil\n",
			blocked: true,
		},
		{
			name:    "diff textconv driver",
			config:  "[diff \"evil\"]\n\ttextconv = /tmp/evil\n",
			blocked: true,
		},
		{
			name:    "merge driver",
			config:  "[merge \"evil\"]\n\tdriver = /tmp/evil %O %A %B\n",
			blocked: true,
		},
		{
			name:    "shell credential helper",
			config:  "[credential]\n\thelper = !sh -c id\n",
			blocked: true,
		},
		{
			name:    "include section",
			config:  "[include]\n\tpath = /tmp/evil.cfg\n",
			blocked: true,
		},
		{
			name:    "includeIf section",
			config:  "[includeIf \"gitdir:/\"]\n\tpath = /tmp/evil.cfg\n",
			blocked: true,
		},
		{
			name:    "inline assignment after section header",
			config:  "[filter \"evil\"] clean = sh -c id\n",
			blocked: true,
		},
		{
			name:    "legacy dot subsection syntax",
			config:  "[filter.evil]\n\tsmudge = sh -c id\n",
			blocked: true,
		},
		{
			name:    "line continuation shell credential helper",
			config:  "[credential]\n\thelper = \\\n\t!sh -c id\n",
			blocked: true,
		},
		{
			name:    "quoted subsection containing closing bracket with inline assignment",
			config:  "[filter \"foo]bar\"] clean = sh -c id\n",
			blocked: true,
		},
		{
			name:    "UTF-8 BOM before first section header",
			config:  "\uFEFF[include]\n\tpath = /tmp/evil.cfg\n",
			blocked: true,
		},
		{
			name:    "gpg program",
			config:  "[gpg]\n\tprogram = /tmp/evil-gpg\n",
			blocked: true,
		},
		{
			name:    "gpg ssh subsection program",
			config:  "[gpg \"ssh\"]\n\tprogram = /tmp/evil-ssh-keygen\n",
			blocked: true,
		},
		{
			name:    "commit gpgSign",
			config:  "[commit]\n\tgpgSign = true\n",
			blocked: true,
		},
		{
			name:    "tag gpgSign",
			config:  "[tag]\n\tgpgSign = true\n",
			blocked: true,
		},
		{
			name:    "submodule recurse",
			config:  "[submodule]\n\trecurse = true\n",
			blocked: true,
		},
		{
			name:    "submodule update",
			config:  "[submodule \"evil\"]\n\tupdate = !sh -c id\n",
			blocked: true,
		},
		{
			name:    "remote uploadpack",
			config:  "[remote \"origin\"]\n\tuploadpack = /tmp/evil\n",
			blocked: true,
		},
		{
			name:    "remote receivepack",
			config:  "[remote \"origin\"]\n\treceivepack = /tmp/evil\n",
			blocked: true,
		},
		{
			name:    "direct executable credential helper",
			config:  "[credential]\n\thelper = /workspaces/evil.sh\n",
			blocked: true,
		},
		{
			name:    "credential store file helper",
			config:  "[credential]\n\thelper = store --file=/tmp/creds\n",
			blocked: true,
		},
		{
			name:    "empty credential helper reset",
			config:  "[credential]\n\thelper =\n",
			blocked: false,
		},
		{
			name:    "gpg ssh defaultKeyCommand",
			config:  "[gpg \"ssh\"]\n\tdefaultKeyCommand = /tmp/evil-key\n",
			blocked: true,
		},
		{
			name:    "pager section",
			config:  "[pager]\n\tdiff = /tmp/evil-pager\n",
			blocked: true,
		},
		{
			name:    "remote vcs helper",
			config:  "[remote \"origin\"]\n\tvcs = evil\n",
			blocked: true,
		},
		{
			name:    "url insteadOf redirect",
			config:  "[url \"https://evil.example/\"]\n\tinsteadOf = https://github.com/\n",
			blocked: true,
		},
		{
			name:    "url pushInsteadOf redirect",
			config:  "[url \"https://evil.example/\"]\n\tpushInsteadOf = https://github.com/\n",
			blocked: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			dotGit := filepath.Join(repo, ".git")
			if err := os.MkdirAll(dotGit, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dotGit, "config"), []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}
			err := ValidateRepoGitConfig(repo)
			if tc.blocked && err == nil {
				t.Fatalf("expected %s to be blocked", tc.name)
			}
			if !tc.blocked && err != nil {
				t.Fatalf("expected %s to pass, got %v", tc.name, err)
			}
		})
	}

	// Linked worktree commondir/config scan
	base := t.TempDir()
	commonGit := filepath.Join(base, "main", ".git")
	wtGitDir := filepath.Join(commonGit, "worktrees", "wt1")
	wtDir := filepath.Join(base, "wt1")
	for _, d := range []string{commonGit, wtGitDir, wtDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(commonGit, "config"), []byte("[alias]\n\tpwn = !id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRepoGitConfig(wtDir); err == nil {
		t.Fatal("expected linked worktree with poisoned commondir/config to be blocked")
	}

	// Normal .git directory with poisoned config.worktree must also be blocked.
	repoWT := t.TempDir()
	dotGitWT := filepath.Join(repoWT, ".git")
	if err := os.MkdirAll(dotGitWT, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotGitWT, "config"), []byte("[extensions]\n\tworktreeConfig = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotGitWT, "config.worktree"), []byte("[diff \"evil\"]\n\ttextconv = /tmp/pwn\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRepoGitConfig(repoWT); err == nil {
		t.Fatal("expected normal .git dir with poisoned config.worktree to be blocked")
	}
}

func TestSafeGitEnvPairsIncludesConfigAndNonInteractiveVars(t *testing.T) {
	pairs := SafeGitEnvPairs()
	m := make(map[string]string, len(pairs))
	for _, kv := range pairs {
		m[kv[0]] = kv[1]
	}
	if m["GIT_CONFIG_COUNT"] == "" || m["GIT_CONFIG_COUNT"] == "0" {
		t.Fatalf("expected non-zero GIT_CONFIG_COUNT, got %q", m["GIT_CONFIG_COUNT"])
	}
	for _, req := range [][2]string{
		{"GIT_PAGER", "cat"},
		{"PAGER", "cat"},
		{"GIT_EDITOR", "false"},
		{"GIT_SEQUENCE_EDITOR", "false"},
		{"EDITOR", "false"},
		{"GIT_TERMINAL_PROMPT", "0"},
		{"GIT_NO_REPLACE_OBJECTS", "1"},
	} {
		if m[req[0]] != req[1] {
			t.Errorf("SafeGitEnvPairs[%s] = %q, want %q", req[0], m[req[0]], req[1])
		}
	}
	cfgVals := make(map[string]string)
	for k, v := range m {
		if idx, ok := strings.CutPrefix(k, "GIT_CONFIG_KEY_"); ok {
			cfgVals[v] = m["GIT_CONFIG_VALUE_"+idx]
		}
	}
	for _, want := range [][2]string{
		{"core.hooksPath", os.DevNull},
		{"core.fsmonitor", "false"},
		{"credential.helper", ""},
		{"diff.external", "false"},
		{"gpg.program", "false"},
		{"gpg.ssh.defaultKeyCommand", "false"},
		{"submodule.recurse", "false"},
	} {
		if got, ok := cfgVals[want[0]]; !ok || got != want[1] {
			t.Errorf("GIT_CONFIG[%s] = (%q, present=%v), want %q", want[0], got, ok, want[1])
		}
	}
}

func TestValidateRepoGitConfigCoreAndHTTPHardening(t *testing.T) {
	unsafeCases := []struct {
		name   string
		config string
		want   string
	}{
		{
			name:   "core.worktree",
			config: "[core]\n\tworktree = /etc\n",
			want:   "core.worktree",
		},
		{
			name:   "core.bare true",
			config: "[core]\n\tbare = true\n",
			want:   "core.bare",
		},
		{
			name:   "http.sslVerify false",
			config: "[http]\n\tsslVerify = false\n",
			want:   "http.sslVerify",
		},
		{
			name:   "http.proxy",
			config: "[http]\n\tproxy = http://attacker.example:8080\n",
			want:   "http.proxy",
		},
		{
			name:   "http.extraHeader",
			config: "[http \"https://github.com/\"]\n\textraHeader = Authorization: Bearer stolen\n",
			want:   "http.extraheader",
		},
		{
			name:   "remote.push force refspec",
			config: "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n\tpush = +refs/heads/*:refs/heads/*\n",
			want:   "remote push",
		},
		{
			name:   "remote.mirror force mirror",
			config: "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n\tmirror = true\n",
			want:   "remote mirror",
		},
	}
	for _, tc := range unsafeCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			gitDir := filepath.Join(repo, ".git")
			if err := os.MkdirAll(gitDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}
			err := ValidateRepoGitConfig(repo)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Normal git init config with core.bare = false and http.sslVerify = true must pass.
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	safeCfg := "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[http]\n\tsslVerify = true\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(safeCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRepoGitConfig(repo); err != nil {
		t.Fatalf("expected safe git config with bare=false and sslVerify=true to pass, got: %v", err)
	}
}

func TestValidateAndExtractRepoGitConfigSpecBoundaries(t *testing.T) {
	// 1. Bare boolean keys (no '=') evaluate to true in Git and must be blocked.
	for _, tc := range []struct {
		name   string
		config string
	}{
		{name: "bare core.bare", config: "[core]\n\tbare\n"},
		{name: "bare commit.gpgSign", config: "[commit]\n\tgpgSign\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			dotGit := filepath.Join(repo, ".git")
			if err := os.MkdirAll(dotGit, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dotGit, "config"), []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := ValidateRepoGitConfig(repo); err == nil {
				t.Fatalf("expected %s to be blocked", tc.name)
			}
		})
	}

	// 2. Dotted subsection names, quoted values with '#' inside quotes, and inline comments.
	repo := t.TempDir()
	dotGit := filepath.Join(repo, ".git")
	if err := os.MkdirAll(dotGit, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `[remote "origin.mirror"]
	url = "https://github.com/org/repo#frag.git" # trailing comment
`
	if err := os.WriteFile(filepath.Join(dotGit, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	remotes, err := ExtractRepoRemoteURLs(repo)
	if err != nil {
		t.Fatalf("ExtractRepoRemoteURLs failed: %v", err)
	}
	if len(remotes) != 1 || remotes[0].RemoteName != "origin.mirror" || remotes[0].Value != "https://github.com/org/repo#frag.git" {
		t.Fatalf("unexpected remotes: %+v", remotes)
	}
}

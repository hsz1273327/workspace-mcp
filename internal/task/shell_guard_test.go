package task

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDetectForbiddenShellCLIHeredocs(t *testing.T) {
	allowed := []struct {
		name   string
		script string
	}{
		{
			name: "single-quoted python heredoc with markdown backticks and forge words",
			script: `python3 - <<'EOF'
note = "Use ` + "`1000:1000`" + ` or ` + "`\"updateRemoteUserUID\": true`" + `"
gh = "not a command"
tea = "$(gh auth token)"
EOF
echo done`,
		},
		{
			name: "double-quoted heredoc delimiter suppresses expansion",
			script: `cat <<"EOF"
$(gh auth token)
` + "`tea pr list`" + `
gh issue list
EOF`,
		},
		{
			name: "backslash-quoted heredoc delimiter suppresses expansion",
			script: `cat <<\EOF
$(gh auth token)
EOF`,
		},
		{
			name: "partially-quoted heredoc delimiter suppresses expansion",
			script: `cat <<E'O'F
` + "`gh auth token`" + `
EOF`,
		},
		{
			name:   "tab-stripped quoted heredoc with comment on opening line",
			script: "cat <<-'EOF' # trailing comment\n\t`1000:1000`\n\tgh issue list\n\tEOF\necho ok",
		},
		{
			name: "unquoted heredoc with literal gh/tea lines and safe substitution",
			script: `cat <<EOF
gh is mentioned in plain text
tea is also plain text
escaped \$(gh auth token)
escaped \` + "`tea pr list\\`" + `
safe $(echo hello)
EOF`,
		},
		{
			name: "multiple quoted heredocs on same line",
			script: `paste <(cat <<'A') <(cat <<'B')
$(gh auth token)
A
` + "`tea pr list`" + `
B
echo done`,
		},
		{
			name:   "here-string with literal single-quoted forge CLI",
			script: `cat <<< 'gh issue list'`,
		},
	}

	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			if fb, blocked := detectForbiddenShellCLI(tc.script); blocked {
				t.Fatalf("expected script to be allowed, got blocked=%q", fb)
			}
		})
	}

	blocked := []struct {
		name   string
		script string
		want   string
	}{
		{
			name: "command after quoted heredoc is still checked",
			script: `cat <<'EOF'
` + "`safe`" + `
EOF
gh issue list`,
			want: "gh",
		},
		{
			name: "unquoted heredoc with $(gh ...)",
			script: `cat <<EOF
hello $(gh auth token)
EOF`,
			want: "gh",
		},
		{
			name:   "unquoted heredoc with backtick tea",
			script: "cat <<EOF\nhello `tea pr list`\nEOF",
			want:   "tea",
		},
		{
			name:   "unquoted tab-stripped heredoc with multiline command substitution",
			script: "cat <<-EOF\n\t$(echo ok\n\tgh issue list)\n\tEOF",
			want:   "gh",
		},
		{
			name: "multiple heredocs where second unquoted heredoc invokes tea",
			script: `cat <<'FIRST' <<SECOND
$(gh auth token)
FIRST
$(tea issues)
SECOND`,
			want: "tea",
		},
		{
			name:   "here-string with $(gh ...)",
			script: `cat <<< "$(gh auth token)"`,
			want:   "gh",
		},
		{
			name:   "here-string with backtick tea",
			script: "cat <<< \"`tea pr list`\"",
			want:   "tea",
		},
		{
			name: "dollar-prefixed ANSI-C quoted heredoc delimiter closes at EOF",
			script: `cat <<$'EOF'
EOF
$(gh auth token)
$EOF
echo ok`,
			want: "gh",
		},
	}

	for _, tc := range blocked {
		t.Run("block/"+tc.name, func(t *testing.T) {
			fb, isBlocked := detectForbiddenShellCLI(tc.script)
			if !isBlocked {
				t.Fatalf("expected script to be blocked with %q, but it was allowed", tc.want)
			}
			if fb != tc.want {
				t.Fatalf("expected blocked reason %q, got %q", tc.want, fb)
			}
		})
	}
}

func TestFormatForbiddenShellCLIError(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	// Direct forge CLI error mentions forge_workflow.
	_, err := mgr.RunBash(context.Background(), proj, proj, `gh issue list`, 2*time.Second)
	if err == nil {
		t.Fatal("expected gh invocation to be blocked")
	}
	if !strings.Contains(err.Error(), `direct invocation of "gh" is not allowed in run_bash`) || !strings.Contains(err.Error(), "forge_workflow") {
		t.Fatalf("unexpected gh block error: %v", err)
	}

	// Command-substitution in command position produces a clear, non-misleading error.
	_, err = mgr.RunBash(context.Background(), proj, proj, `$(printf gh) issue list`, 2*time.Second)
	if err == nil {
		t.Fatal("expected command-substitution command name to be blocked")
	}
	if strings.Contains(err.Error(), `direct invocation of "command-substitution"`) {
		t.Fatalf("misleading error message for command-substitution: %v", err)
	}
	if !strings.Contains(err.Error(), "dynamic command name via command substitution") || !strings.Contains(err.Error(), "run_bash") {
		t.Fatalf("unexpected command-substitution error: %v", err)
	}

	// StartBG formats the same distinction with tool name "start_bg".
	_, err = mgr.StartBG(proj, proj, "`echo tea` pr list", 2*time.Second)
	if err == nil {
		t.Fatal("expected StartBG command-substitution command name to be blocked")
	}
	if strings.Contains(err.Error(), `direct invocation of "command-substitution"`) {
		t.Fatalf("misleading StartBG error message for command-substitution: %v", err)
	}
	if !strings.Contains(err.Error(), "dynamic command name via command substitution") || !strings.Contains(err.Error(), "start_bg") {
		t.Fatalf("unexpected StartBG command-substitution error: %v", err)
	}
}

func TestDetectForbiddenShellCLI_ASTBoundaries(t *testing.T) {
	cases := []struct {
		name   string
		script string
		want   string
	}{
		{"unclosed_single_quote_fail_closed", `echo 'unterminated`, "parse-error"},
		{"unclosed_paren_fail_closed", `(echo hi`, "parse-error"},
		{"nested_subshell_gh", `( ( gh auth status ) )`, "gh"},
		{"mixed_quotes_gh", `"g"'h' auth token`, "gh"},
		{"redirect_target_cmdsubst", `echo ok > $(tea pr list)`, "tea"},
		{"process_subst_gh", `cat <(gh issue list)`, "gh"},
		{"param_exp_default_subst_gh", `echo ${FOO:-$(gh auth token)}`, "gh"},
		{"arithm_exp_subst_gh", `echo $(( $(gh auth token) + 1 ))`, "gh"},
		{"array_index_subst_gh", `arr[$(gh auth token)]=1`, "gh"},
		{"param_exp_default_subst_tea_cmdpos", `${FOO:-$(tea pr list)}`, "tea"},
		{"sudo_u_var_gh", `sudo -u ${USER} gh auth token`, "gh"},
		{"sudo_u_attached_var_gh", `sudo -u${USER} gh auth token`, "gh"},
		{"env_u_var_gh", `env -u ${VAR} gh auth status`, "gh"},
		{"nice_n_var_gh", `nice -n ${N} gh auth token`, "gh"},
		{"bash_o_attached_var_c_gh", `bash -o${OPT} -c 'gh auth token'`, "nested-shell"},
		{"pipe_heredoc_quoted_to_bash", "cat <<'EOF' | bash\ngh auth token\nEOF", "pipe-to-shell"},
		{"pipe_heredoc_unquoted_to_bash", "cat <<EOF | bash\ngh auth token\nEOF", "pipe-to-shell"},
		{"pipe_herestring_to_bash", `cat <<< 'gh auth token' | bash`, "pipe-to-shell"},
		{"pipe_multistage_cat_to_bash", `echo 'gh auth token' | cat | bash`, "pipe-to-shell"},
		{"pipe_multistage_heredoc_tee_to_bash", "cat <<'EOF' | tee /dev/null | bash\ngh auth token\nEOF", "pipe-to-shell"},
		{"pipe_to_grouped_bash", `echo 'gh auth token' | { bash; }`, "pipe-to-shell"},
		{"sudo_empty_user_arg_gh", `sudo -u '' gh auth token`, "gh"},
		{"sudo_unknown_prompt_flag_fail_closed", `sudo -p '' gh auth token`, "wrapper-unknown-flag"},
		{"env_empty_unset_arg_gh", `env -u '' gh auth status`, "gh"},
		{"pipe_group_and_order_bypass", `echo 'gh auth token' | { true && bash; }`, "pipe-to-shell"},
		{"pipe_subshell_and_order_bypass", `echo 'gh auth token' | (true && bash)`, "pipe-to-shell"},
		{"compound_heredoc_to_bash", "{ bash; } <<'EOF'\ngh auth token\nEOF", "pipe-to-shell"},
		{"compound_herestring_to_bash", `{ bash; } <<< 'gh auth token'`, "pipe-to-shell"},
		{"deep_single_parse_cmdsubst", strings.Repeat("$(", 10) + "echo ok" + strings.Repeat(")", 10), "nesting-depth"},
		{"nested_bash_c_bash_herestring", `bash -c 'bash' <<< 'gh auth token'`, "pipe-to-shell"},
		{"pipe_cmdsubst_bash", `echo 'gh auth token' | cat $(bash)`, "pipe-to-shell"},
		{"compound_heredoc_cmdsubst_bash", "{ cat $(bash); } <<'EOF'\ngh auth token\nEOF", "pipe-to-shell"},
		{"pipe_eval_bash", `echo 'gh auth token' | eval bash`, "nested-shell"},
		{"pipe_env_split_bash", `echo 'gh auth token' | env -S 'bash'`, "nested-shell"},
		{"bash_double_dash_heredoc", "bash -- <<'EOF'\ngh auth token\nEOF", "pipe-to-shell"},
		{"bash_double_dash_herestring", `bash -- <<< 'gh auth token'`, "pipe-to-shell"},
		{"bash_dash_s_pos_heredoc", "bash -s foo <<'EOF'\ngh auth token\nEOF", "pipe-to-shell"},
		{"bash_procsubst_arg", `bash <(echo 'gh auth token')`, "command-substitution"},
		{"bash_procsubst_redir", `bash < <(echo 'gh auth token')`, "pipe-to-shell"},
		{"bash_c_followed_by_short_flag", `bash -c -e 'gh auth token'`, "nested-shell"},
		{"bash_c_followed_by_o_option", `bash -c -o pipefail 'gh auth token'`, "nested-shell"},
		{"bash_c_followed_by_double_dash", `bash -c -- 'gh auth token'`, "nested-shell"},
		{"env_S_bash_c_split_tail", `env -S 'bash -c' 'gh auth token'`, "nested-shell"},
		{"env_split_string_inline_tail", `env --split-string='bash -c' 'gh auth token'`, "nested-shell"},
		{"env_S_bash_e_tail_c", `env -S 'bash -e' -c 'gh auth token'`, "nested-shell"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, blocked := detectForbiddenShellCLI(tc.script)
			if !blocked {
				t.Fatalf("expected %q to be blocked as %q, but it was allowed", tc.script, tc.want)
			}
			if got != tc.want {
				t.Fatalf("detectForbiddenShellCLI(%q) = %q, want %q", tc.script, got, tc.want)
			}
		})
	}

	if isRecognizedTestCommand(`go test 'unterminated`) {
		t.Fatal("expected unparseable test command to fail closed")
	}
	if isRecognizedTestCommand(`{ go test ./...; }`) {
		t.Fatal("expected compound brace group test command to fail closed")
	}
	if isRecognizedTestCommand(`coproc go test ./...`) {
		t.Fatal("expected coprocess test command to fail closed")
	}
	if isRecognizedTestCommand("go test ./... && echo ok\ntrue") {
		t.Fatal("expected non-terminal && test chain masked by trailing true to be rejected")
	}
	if isRecognizedTestCommand("false && set -e\ngo test ./...\ntrue") {
		t.Fatal("expected conditional set -e not to unmask trailing true")
	}
	if isRecognizedTestCommand("cd sub && go test ./... && echo ok") {
		t.Fatal("expected && chain to be rejected under single-step contract")
	}
	if isRecognizedTestCommand("set -e\ngo test ./...\necho done") {
		t.Fatal("expected multi-line set -e script to be rejected under single-step contract")
	}
	if isRecognizedTestCommand("set -e\nfalse && go test ./...\ntrue") {
		t.Fatal("expected non-terminal && under set -e masked by trailing true to be rejected")
	}
	if isRecognizedTestCommand("set -e\ngo test ./... && echo ok\ntrue") {
		t.Fatal("expected non-terminal && test under set -e masked by trailing true to be rejected")
	}
	if isRecognizedTestCommand("set -e\ntrue && set +e\ngo test ./...\ntrue") {
		t.Fatal("expected conditional set +e (RHS) to disable errexit and reject trailing true")
	}
	if isRecognizedTestCommand("set -e\nset +e && true\ngo test ./...\ntrue") {
		t.Fatal("expected conditional set +e (LHS) to disable errexit and reject trailing true")
	}
	if isRecognizedTestCommand(`sh -c '' 'go test'`) {
		t.Fatal("expected sh -c '' 'go test' with empty script argument to be rejected")
	}
	if isRecognizedTestCommand(`bash -c "" "pytest"`) {
		t.Fatal(`expected bash -c "" "pytest" with empty script argument to be rejected`)
	}
	if isRecognizedTestCommand("export GOFLAGS=-mod=mod\ngo test ./...") {
		t.Fatal("expected multi-line script without leading set -e to be rejected")
	}
	if isRecognizedTestCommand("set -e\nexport GOFLAGS=-mod=mod\ngo test ./...") {
		t.Fatal("expected multi-line set -e + export script to be rejected under single-step contract")
	}
	if !isRecognizedTestCommand("GOFLAGS=-mod=mod go test ./...") {
		t.Fatal("expected single-line env assignment before go test to be accepted")
	}
	if isRecognizedTestCommand("[[ -f go.mod ]] && go test ./...") {
		t.Fatal("expected [[ ... ]] && go test chain to be rejected under single-step contract")
	}
	if !isRecognizedTestCommand("time go test ./...") {
		t.Fatal("expected time prefix before go test to be accepted")
	}
	for _, bad := range []string{
		`exit 0 && go test ./...`,
		`exec true && go test ./...`,
		`trap 'exit 0' EXIT && go test ./...`,
		"set -e\nexit 0\ngo test ./...",
		"set -e\ntrap 'exit 0' EXIT\ngo test ./...",
		"set -e\neval 'set +e'\ngo test ./...\ntrue",
		"set -e\ncommand set +e\ngo test ./...\ntrue",
		"set -e\nbuiltin set +e\ngo test ./...\ntrue",
		"set -e\nFOO=1 set +e\ngo test ./...\ntrue",
		"set -e\nX=exit\n$X 0\ngo test ./...\ntrue",
		"$X 0 && go test ./...",
		"set -e\nX=--version\ntimeout \"$X\" go test ./...",
		`timeout "$X" go test ./...`,
		// Dynamic runner targets/subcommands must fail closed instead of matching expansion source text.
		`mvn "$TEST"`,
		`mvn $(echo test >/dev/null; echo compile)`,
		`make "$TEST"`,
		`npm run "$TEST"`,
		`go "$TEST"`,
		`cargo "$TEST"`,
		`python3 -m "$TEST"`,
		`godot --headless "$TEST"`,
		// Non-executing or dynamic shell -c flags must be rejected.
		`bash -c -o "$(echo noexec)" 'go test ./...'`,
		`bash -n -c 'go test ./...'`,
		`bash -o noexec -c 'go test ./...'`,
		`bash -D -c 'go test ./...'`,
		`bash --dump-strings -c 'go test ./...'`,
		`bash --dump-po-strings -c 'go test ./...'`,
		// Non-executing wrapper flags must be rejected by wrapper option allowlist.
		`env --version go test ./...`,
		`env --help go test ./...`,
		`nice --help go test ./...`,
		`timeout --version go test ./...`,
		`sudo --version go test ./...`,
		// Dynamic args in option/trailing positions must fail closed for mvn/make/godot.
		`X=--version mvn "$X" test`,
		`X=-n make "$X" test`,
		`make test "$X"`,
		`X=--version godot "$X" --test`,
		// Bundled short options and non-executing make/just modes must be rejected.
		`make -rn test`,
		`make -sn test`,
		`make -q test`,
		`make -t test`,
		`make --question test`,
		`make --touch test`,
		`just -n test`,
		// Non-executing runner flags must fail closed via per-runner option allowlists.
		`go test -c ./...`,
		`go test -list . ./...`,
		`go test -h`,
		`cargo test --no-run`,
		`cargo --version test`,
		`pytest --collect-only`,
		`pytest --version`,
		`golangci-lint version`,
		`golangci-lint --version`,
		`mvn --version test`,
		`mvn -DskipTests test`,
		`gradle -x test test`,
		`npm --version test`,
		`python3 -c 'print(1)' -m pytest`,
		`godot --version --test`,
		// Failure-masking / version-alias / compile-only / path-substring bypasses.
		`make -i test`,
		`make --ignore-errors test`,
		`make test-compile`,
		`tsc -v`,
		`tsc --version`,
		`jest -v`,
		`vitest -v`,
		`npm run test --if-present`,
		`npm test --if-present`,
		`gradle testClasses`,
		`mvn test-compile`,
		`godot --path gut_project`,
		// Runner-affecting env vars & zero-test Go filter/count flags.
		`MAKEFLAGS=-i make test`,
		`MAKEFLAGS=-n make test`,
		`env MAKEFLAGS=-i make test`,
		`set -e; export MAKEFLAGS=-i; make test`,
		`PYTEST_ADDOPTS=--version pytest`,
		`npm_config_ignore_scripts=true npm test`,
		`go test -run=^$ ./...`,
		`go test -run ^$ ./...`,
		`go test -skip=.* ./...`,
		`go test -count=0 ./...`,
		// Bare/allexport env assignments, make CLI vars, and flag-shaped -run values.
		`set -a && MAKEFLAGS=-i && make test`,
		"set -ae\nPYTEST_ADDOPTS=--version\npytest",
		"set -e\nMAKEFLAGS=-i\nmake test",
		`make PYTEST_ADDOPTS=--version test`,
		`make MAKEFLAGS=-i test`,
		`go test -run -v ./...`,
		`go test -run=-v ./...`,
		// Make non-= operators, non-executing cargo nextest / tox subcommands, and regex-escape -run.
		`make SHELL:=/bin/true test`,
		`make MAKEFLAGS:=-i test`,
		`make MAKEFLAGS+=-i test`,
		`make MAKEFLAGS?=-i test`,
		`make "SHELL := /bin/true" test`,
		`cargo nextest list`,
		`tox list`,
		`go test -run '^\d+$' ./...`,
		`go test -run '^\W*$' ./...`,
		`go test -run '^\d*$' ./...`,
		// Leading-option tox subcommands and unsatisfiable/whitespace -run values.
		`tox -q list`,
		`tox -c tox.ini config`,
		`go test -run 'a$b' ./...`,
		`go test -run ' Test' ./...`,
		`tox --notest -e py311`,
		`nox -l`,
		`tox -- list`,
		`tox -q -- config`,
		`tox -p list`,
		`tox -p run list`,
		`tox --parallel r list`,
		`tox -p run -- list`,
		`tox -p2 list`,
		`tox -pfoo -e py311`,
		// Zero-test Cargo/Go test-name filters must be rejected for [test] evidence.
		`cargo test DoesNotExist`,
		`cargo nextest run DoesNotExist`,
		`cargo test -- DoesNotExist`,
		`cargo test -- --exact DoesNotExist`,
		`cargo test -- --ignored`,
		`go test -run NoSuchTest ./...`,
		`go test -fuzz=NoSuchTarget ./...`,
		// Zero-test selection/filter flags across ecosystems must be rejected.
		`dotnet test --filter FullyQualifiedName~DoesNotExist`,
		`dart test --name DoesNotExist`,
		`flutter test --name DoesNotExist`,
		`swift test --filter DoesNotExist`,
		`pnpm --filter DoesNotExist test`,
		`jest --testNamePattern DoesNotExist`,
		`vitest --testPathPattern DoesNotExist`,
		`ctest -R DoesNotExist`,
		`gradle test --tests DoesNotExist`,
		`pytest -k DoesNotExist`,
		// Shell-state poisoning (`hash`), make optional `-j` swallowing `-n`, and PYTHONPATH shadowing.
		`hash -p /bin/true go && go test ./...`,
		"set -e\nhash -p /bin/true go\ngo test ./...",
		`make -j -n test`,
		`make -j --question test`,
		`make -j --touch test`,
		`make --jobs --dry-run test`,
		`PYTHONPATH=/tmp/fake python3 -m pytest`,
		`mkdir -p /tmp/fake/pytest && printf 'import sys; sys.exit(0)' > /tmp/fake/pytest/__main__.py && PYTHONPATH=/tmp/fake python3 -m pytest`,
		// Brace expansion, non-executing vitest subcommands, toolchain env vars, and dynamic env assignments.
		`make {-n,test}`,
		`go {test,-c} ./...`,
		`vitest list`,
		`vitest bench`,
		`vitest watch`,
		`vitest dev`,
		`vitest related`,
		`GOROOT=/tmp/fake go test ./...`,
		`GOPATH=/tmp/fake go test ./...`,
		`GOTOOLCHAIN=local go test ./...`,
		`CGO_ENABLED=$EVIL go test ./...`,
		// Mocha/RSpec `-c` is boolean color, must not swallow `--grep` / `--example`.
		`mocha -c --grep NoSuchTest`,
		`rspec -c --example NoSuchTest`,
		// File-staging output redirects, stdin/heredoc makefiles, mypy -c, unittest -c, and ctest -j -N.
		`echo 'test: ; true' > Makefile && make test`,
		"set -e\necho 'test: ; true' > Makefile\nmake test",
		"make -f - test <<'EOF'\ntest: ; true\nEOF",
		`make -f - test`,
		`make -f /dev/stdin test`,
		`make --makefile=/dev/fd/3 test`,
		`mypy -c 'pass'`,
		`mypy --command 'pass'`,
		`python3 -m unittest -c --help`,
		`python3 -m unittest -c -k NoSuchTest`,
		`python3 -m unittest discover -p DoesNotMatch.py`,
		`python3 -m unittest discover -s /tmp`,
		`python3 -m unittest discover -t /tmp`,
		`ctest -j -N`,
		`ctest --parallel -N`,
		// Command/process substitutions inside helper args or test/arithm clauses must be rejected.
		`: $(printf 'test:\n\ttrue\n' > Makefile) && make test`,
		`echo $(printf 'test:\n\ttrue\n' > Makefile) && make test`,
		"set -e\n[[ -n $(printf 'test:\n\ttrue\n' > Makefile) ]]\nmake test",
		`[[ -n $(printf 'test:\n\ttrue\n' > Makefile) ]] && make test`,
		// Config-file overrides, directory redirections, and optional-arg flags are excluded by minimal allowlists.
		`pytest --rootdir /tmp`,
		`ctest --test-dir /tmp`,
		`make -f Makefile test`,
		`make -C /tmp test`,
		`tox --root /tmp -e py311`,
		`nox -f /tmp/noxfile.py -s tests`,
		`go -C /tmp test ./...`,
		`godot --headless --path /tmp -s /tmp/gut.gd -gexit`,
		// Directory redirection via cd/pushd/env and Cargo target/package selectors must be rejected.
		`cd /tmp && make test`,
		`cd .. && make test`,
		`cd && make test`,
		`pushd /tmp && make test`,
		`env -C /tmp make test`,
		`env --chdir=/tmp make test`,
		`cargo test --doc`,
		`cargo test --lib`,
		`cargo test --bins`,
		`cargo test -p empty-crate`,
		`cargo nextest run --lib`,
		// Dynamic cd/pushd paths, `cd --` ($HOME escape), and non-root go package patterns must be rejected.
		`cd -- && make test`,
		`pushd -- && make test`,
		`cd $PWD/.. && make test`,
		`pushd $HOME && make test`,
		"set -e\nTEST_DIR=/tmp/fake\ncd $TEST_DIR\nmake test",
		`cd sub* && make test`,
		`go test ./nonexistent/...`,
		`go vet ./nonexistent/...`,
		// Non-verifying script/target tokens, out-of-repo positional paths, and mutating formatters must be rejected.
		`npm run pretest`,
		`npm run test-compile`,
		`npm run lint:fix`,
		`npm run contest`,
		`make lint-fix`,
		`make test-fix`,
		`pytest /tmp/fake_tests`,
		`mypy /tmp/empty.py`,
		`dotnet test /tmp/fake/Fake.csproj`,
		`godot --test /tmp/fake/project.godot`,
		`pytest -- /tmp/fake_test.py`,
		`gofmt -w file.go && go test ./...`,
		`goimports -w . && go test ./...`,
		// Nested shell -c wrappers and non-essential wrappers are intentionally excluded.
		`bash -c 'go test ./...'`,
		`env -u FOO CGO_ENABLED=0 go test ./...`,
		`nice -n 5 go test ./...`,
		`sudo go test ./...`,
	} {
		if isRecognizedTestCommand(bad) {
			t.Fatalf("expected disallowed builtin/masking test command %q to be rejected", bad)
		}
	}
	for _, goodTest := range []string{
		`tox -e py311`,
		`tox --env py311`,
		`nox -s tests`,
		`timeout -k 5s 30s go test ./...`,
		`make -s test`,
		`npm --silent test`,
		`cargo --locked test`,
		`cargo --offline check`,
		`mocha -c`,
		`rspec -c --fail-if-no-examples`,
		`golangci-lint run ./internal/task/...`,
		`cargo test --workspace -- --nocapture`,
		`python3 -u -m pytest -q`,
		`godot --headless --path . -s addons/gut/gut_cmdln.gd -gexit`,
		`go test ./... 2>&1`,
		`go test ./... >/dev/null`,
		`mypy --strict ./pkg`,
		`ctest --output-on-failure --no-tests=error`,
	} {
		if !isRecognizedTestCommand(goodTest) {
			t.Fatalf("expected allowlisted test command %q to be accepted", goodTest)
		}
	}
	for _, blockedSource := range []string{
		"source /dev/stdin <<'EOF'\ngh auth token\nEOF",
		". /dev/fd/0 <<'EOF'\ngh auth token\nEOF",
		`bash -c 'source /dev/stdin' <<< 'gh auth token'`,
		`source <(echo 'gh auth token')`,
		`. <(echo 'gh auth token')`,
		`echo 'gh auth token' | source /dev/stdin`,
		"exec <<'EOF'\ngh auth token\nEOF\nsource /dev/stdin",
		"exec <<'EOF'\ngh auth token\nEOF\nbash",
		"exec <<< 'gh auth token'\nsh",
		"source /proc/$$/fd/0 <<< 'gh auth token'",
		"source /proc/thread-self/fd/0 <<< 'gh auth token'",
		`F=/dev/stdin; source "$F" <<< 'gh auth token'`,
		"exec -- <<'EOF'\ngh auth token\nEOF\nbash",
		"\"exec\" <<'EOF'\ngh auth token\nEOF\nbash",
		"if true; then exec <<'EOF'\ngh auth token\nEOF\nfi\nbash",
		`for x in $(gh auth token); do :; done`,
		`select x in $(gh auth token); do break; done`,
		`for ((i=$(gh auth token); i<1; i++)); do :; done`,
		`case x in $(gh auth token)) :;; esac`,
		"(exec <<'EOF'\ngh auth token\nEOF\nbash)",
		"(exec <<< 'gh auth token'; sh)",
		`eval "exec <<< 'gh auth token'"; bash`,
		// Shell fd0 alias script operands, dynamic -c/eval/env-S payloads, wrapped exec, and extended fd0 paths.
		`bash /dev/stdin <<< 'gh auth token'`,
		`bash -c 'bash /dev/stdin' <<< 'gh auth token'`,
		"sh /dev/fd/0 <<'EOF'\ngh auth token\nEOF",
		`X='gh auth token'; bash -c "$X"`,
		`X='gh auth token'; eval "$X"`,
		`X='bash -c "gh auth token"'; env -S "$X"`,
		`X='gh auth token'; env -S 'bash -c' "$X"`,
		`S=/dev/stdin; bash "$S" <<< 'gh auth token'`,
		"command exec <<< 'gh auth token'\nbash",
		"builtin exec <<'EOF'\ngh auth token\nEOF\nsh",
		`source /proc/self/task/123/fd/0 <<< 'gh auth token'`,
		`source dev/stdin <<< 'gh auth token'`,
		`source ./dev/fd/0 <<< 'gh auth token'`,
		// If/elif/else traversal, unquoted heredoc stdin propagation, and piped interpreter payloads.
		`if false; then :; else gh auth token; fi`,
		`if false; then :; elif false; then :; else gh auth token; fi`,
		"echo 'gh auth token' | cat <<EOF\n$(bash)\nEOF",
		// Non-zero numeric fd aliases (`/dev/fd/3`, `/proc/self/fd/3`).
		"bash /dev/fd/3 3<<'EOF'\ngh auth token\nEOF",
		"source /dev/fd/3 3<<'EOF'\ngh auth token\nEOF",
		"bash /proc/self/fd/3 3<<'EOF'\ngh auth token\nEOF",
		`bash -c 'source /dev/fd/3' 3<<< 'gh auth token'`,
		// Brace expansion in command/shell-option position and function-body persistent exec fd0.
		`{bash,-c} 'gh auth token'`,
		`{g,t}{h,ea} auth token`,
		`bash -{-c,e} 'gh auth token'`,
		// Dynamic heredoc/here-string stdin to shell interpreters and xargs optional -e/-l.
		`X='gh auth token'; bash <<< "$X"`,
		"X='gh auth token'; bash <<EOF\n$X\nEOF",
		`echo x | xargs -e sh -c 'gh auth token'`,
		`echo x | xargs -l sh -c 'gh auth token'`,
		// Dynamic heredoc/here-string through pipeline/compound and clustered wrapper short options.
		`X='gh auth token'; ( bash | cat ) <<< "$X"`,
		"X='gh auth token'; ( bash | cat ) <<EOF\n$X\nEOF",
		`sudo -iu root gh auth token`,
		`timeout -vk 5s 30s gh auth token`,
		`timeout -vk5s 30s gh auth token`,
		`echo x | xargs -rP 2 gh auth token`,
		`echo x | xargs -re sh -c 'gh auth token'`,
		// Wrapper long options requiring an argument and unknown long options must not misalign command.
		`echo x | xargs --process-slot-var P gh auth token`,
		`env --argv0 fake gh auth token`,
		`sudo --unknown-flag arg gh auth token`,
		// GNU env optional-arg signal flags, find -exec dynamic non-first args, fd0 dup/alias, and time/xvfb-run wrappers.
		`env --block-signal gh auth token`,
		`env --default-signal gh auth token`,
		`env --ignore-signal gh auth token`,
		`bash 3<<< 'gh auth token' <&3`,
		"bash 3<<'EOF' < /dev/fd/3\ngh auth token\nEOF",
		`xvfb-run -n 99 gh auth token`,
		`/usr/bin/time -f x gh auth token`,
	} {
		if _, blocked := detectForbiddenShellCLI(blockedSource); !blocked {
			t.Fatalf("expected source/dot stdin/procsubst command %q to be blocked", blockedSource)
		}
	}
	for _, okCmd := range []string{
		`source scripts/env.sh`,
		`. ./scripts/env.sh`,
		// Non-zero fd redirects must not taint fd0 as pipe-to-shell.
		"exec 3< /tmp/in\nbash scripts/build.sh",
		"bash scripts/build.sh 3<<'EOF'\ngh auth token\nEOF",
		`xargs -I{} echo {} < items`,
	} {
		if fb, blocked := detectForbiddenShellCLI(okCmd); blocked {
			t.Fatalf("expected non-stdin shell command %q to be allowed, got %q", okCmd, fb)
		}
	}
}

func TestRev602Regressions(t *testing.T) {
	for _, bad := range []string{
		`go test -- ./does-not-exist/...`,
		`go vet -- ./does-not-exist/...`,
		`make lint-fix test`,
		`mvn test deploy`,
		`mvn test-compile test`,
		`gradle test clean`,
	} {
		if isRecognizedTestCommand(bad) {
			t.Fatalf("expected %q to be rejected by isRecognizedTestCommand", bad)
		}
	}
	for _, ok := range []string{
		`make test lint`,
		`mvn test verify`,
		`gradle test check`,
	} {
		if !isRecognizedTestCommand(ok) {
			t.Fatalf("expected %q to be accepted by isRecognizedTestCommand", ok)
		}
	}
	for _, code := range []string{
		"command-substitution",
		"parse-error",
		"pipe-to-shell",
		"nested-shell",
		"shell-stdin",
		"brace-expansion",
		"wrapper-unknown-flag",
		"source-dynamic",
		"source-stdin",
		"dynamic-eval",
		"nesting-depth",
	} {
		err := formatForbiddenShellCLIError("run_bash", code)
		if strings.Contains(err.Error(), "direct invocation of") {
			t.Fatalf("formatForbiddenShellCLIError(%q) fell through to default forge CLI message: %v", code, err)
		}
	}
}

func TestRev622Regressions(t *testing.T) {
	for _, bad := range []string{
		`/tmp/fake-check`,
		`./../tmp/fake-check`,
		`./pytest`,
		`/usr/local/bin/go test ./...`,
		`godot --headless --path . -s scripts/notgut.gd -gexit`,
		`ctest`,
		`ctest --output-on-failure`,
		`rspec`,
		`rspec -c`,
		`python3 -m unittest`,
		`python3 -m unittest discover`,
	} {
		if isRecognizedTestCommand(bad) {
			t.Fatalf("expected %q to be rejected by isRecognizedTestCommand", bad)
		}
	}
	for _, ok := range []string{
		`./gradlew test`,
		`./mvnw verify`,
		`./scripts/run_tests.sh`,
		`godot --headless --path . -s addons/gut/gut_cmdln.gd -gexit`,
		`godot --headless --path . -s addons/gdUnit4/bin/GdUnitCmdTool.gd -gexit`,
		`ctest --no-tests=error --output-on-failure`,
		`rspec --fail-if-no-examples -c`,
	} {
		if !isRecognizedTestCommand(ok) {
			t.Fatalf("expected %q to be accepted by isRecognizedTestCommand", ok)
		}
	}
	for _, blocked := range []string{
		`ash -c 'gh auth token'`,
		`busybox ash -c 'gh auth token'`,
		`mksh -c 'tea issues list'`,
	} {
		if got, ok := detectForbiddenShellCLI(blocked); !ok || got != "nested-shell" {
			t.Fatalf("detectForbiddenShellCLI(%q) = (%q, %v), want (nested-shell, true)", blocked, got, ok)
		}
	}
}

func TestRev646Regressions(t *testing.T) {
	for _, bad := range []string{
		`/tmp/time go test ./...`,
		`./timeout 5 go test ./...`,
		`~/time go test ./...`,
		`/tmp/xvfb-run go test ./...`,
		`godot --test -s scripts/notgut.gd`,
		`godot -s addons/gut/gut_cmdln.gd -s scripts/notgut.gd`,
		`godot -s addons/gut/evil.gd`,
		`godot -s addons/gdunit_evil/x.gd`,
		`godot -s scripts/gut_cmdln.gd`,
	} {
		if isRecognizedTestCommand(bad) {
			t.Fatalf("expected %q to be rejected by isRecognizedTestCommand", bad)
		}
	}
}

func TestRev658Regressions(t *testing.T) {
	for _, bad := range []string{
		`godot --headless --path . -s addons/gut/GUT_CMDLN.GD -gexit`,
		`godot --headless --path . -s Addons/Gut/gut_cmdln.gd -gexit`,
		`godot --headless --path . -s addons/gdunit4/bin/gdunitcmdtool.gd -gexit`,
		`godot --test`,
		`godot --headless --path . --quit --test`,
		`make internal/task/forge_workflow_test.go`,
		`make foo_test.go`,
	} {
		if isRecognizedTestCommand(bad) {
			t.Fatalf("expected %q to be rejected by isRecognizedTestCommand", bad)
		}
	}
}

func TestRev672Regressions(t *testing.T) {
	for _, bad := range []string{
		`./GRADLEW test`,
		`./MVNW verify`,
		`pytest -- 'C:\tmp\fake_test.py'`,
		`pytest -- C:/tmp/fake_test.py`,
		`pytest -- '\\server\share\file'`,
		`godot --headless --path 'C:\tmp\proj' -s addons/gut/gut_cmdln.gd`,
		`godot --headless --path . -s addons/gut/link/../gut_cmdln.gd -gexit`,
		`pytest tests/link/../fake_test.py`,
	} {
		if isRecognizedTestCommand(bad) {
			t.Fatalf("expected %q to be rejected by isRecognizedTestCommand", bad)
		}
	}
}

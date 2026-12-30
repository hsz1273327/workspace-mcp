package task

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type localGitConfigViolation struct {
	File     string
	Line     int
	FuncName string
	Reason   string
}

func (v localGitConfigViolation) String() string {
	return fmt.Sprintf(
		"%s:%d (%s): %s without `--local`; pass `--local` (or route via security.ExtractRepoRemoteURLs) to prevent global/system git config leakage",
		v.File, v.Line, v.FuncName, v.Reason,
	)
}

var gitConfigReadFlags = map[string]bool{
	"--get":           true,
	"--get-all":       true,
	"--get-regexp":    true,
	"--get-urlmatch":  true,
	"--get-color":     true,
	"--get-colorbool": true,
	"--list":          true,
	"-l":              true,
}

// reviewedGitConfigReadAllowlist lists the only reviewed production functions permitted to
// read git config without `--local` (keyed by `<repo-relative-slash-path>:<funcName>`).
// Every entry is asserted to remain live so stale exemptions fail closed.
var reviewedGitConfigReadAllowlist = map[string]string{
	"internal/task/git_commit_msg.go:resolveGitCommentPrefix": "mirrors `git commit` effective core.commentString/core.commentChar stripping (non-security)",
}

func scanBareGitConfigReadSource(relFile string, src any, allowlist map[string]string) ([]localGitConfigViolation, map[string]bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relFile, src, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}
	matchedAllow := make(map[string]bool)
	var violations []localGitConfigViolation

	checkBlock := func(funcName string, body ast.Node) {
		if body == nil {
			return
		}
		var (
			configPos      token.Pos
			readFlag       string
			hasScopedFlag  bool
			hasGitExecHint bool
			implicitKey    string
		)
		// Inspect every string literal (including flattened nested slices/appends/binary '+'
		// constant expressions) inside the function scope so split argv assembly such as
		// `args := []string{"config"}; args = append(args, "--get", key)` or non-literal
		// `exec.Command(gitBin, ...)` cannot bypass detection.
		ast.Inspect(body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				if isGitExecOrArgCall(node) {
					hasGitExecHint = true
				}
				// Check for implicit `git config <dotted.key>` read without explicit --get* flag
				// (e.g., `exec.Command(gitBin, "config", "remote.origin.url")`).
				lits := collectArgStringLiterals(node.Args)
				if key := findImplicitGitConfigReadKey(lits); key != "" && implicitKey == "" {
					implicitKey = key
					if !configPos.IsValid() {
						configPos = node.Pos()
					}
				}
			case *ast.CompositeLit:
				lits := collectArgStringLiterals(node.Elts)
				if key := findImplicitGitConfigReadKey(lits); key != "" && implicitKey == "" {
					implicitKey = key
					if !configPos.IsValid() {
						configPos = node.Pos()
					}
				}
			case *ast.BasicLit:
				if node.Kind != token.STRING {
					return true
				}
				val, err := strconv.Unquote(node.Value)
				if err != nil {
					return true
				}
				switch {
				case val == "config":
					if !configPos.IsValid() {
						configPos = node.Pos()
					}
				case gitConfigReadFlags[val]:
					if readFlag == "" {
						readFlag = val
					}
				case val == "git":
					hasGitExecHint = true
				case val == "--local" || val == "--file" || val == "-f" || strings.HasPrefix(val, "--file="):
					hasScopedFlag = true
				}
			}
			return true
		})

		if !configPos.IsValid() || hasScopedFlag {
			return
		}
		var reason string
		switch {
		case readFlag != "":
			reason = fmt.Sprintf("bare `git config %s`", readFlag)
		case implicitKey != "" && hasGitExecHint:
			reason = fmt.Sprintf("bare implicit `git config %s` read", implicitKey)
		default:
			return
		}
		key := filepath.ToSlash(relFile) + ":" + funcName
		if allowlist != nil {
			if _, ok := allowlist[key]; ok {
				matchedAllow[key] = true
				return
			}
		}
		violations = append(violations, localGitConfigViolation{
			File:     filepath.ToSlash(relFile),
			Line:     fset.Position(configPos).Line,
			FuncName: funcName,
			Reason:   reason,
		})
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		checkBlock(fn.Name.Name, fn.Body)
	}
	return violations, matchedAllow, nil
}

func isGitExecOrArgCall(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name == "gitBaseArgs"
	case *ast.SelectorExpr:
		switch fn.Sel.Name {
		case "Command", "CommandContext", "gitBaseArgs":
			return true
		}
	}
	return false
}

func collectArgStringLiterals(exprs []ast.Expr) []string {
	var out []string
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		switch x := e.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if val, err := strconv.Unquote(x.Value); err == nil {
					out = append(out, val)
				}
			}
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				if s, ok := evalStringConcat(x); ok {
					out = append(out, s)
				}
			}
		case *ast.CompositeLit:
			for _, elt := range x.Elts {
				walk(elt)
			}
		case *ast.CallExpr:
			if ident, ok := x.Fun.(*ast.Ident); ok && ident.Name == "append" {
				for _, a := range x.Args {
					walk(a)
				}
			}
		}
	}
	for _, e := range exprs {
		walk(e)
	}
	return out
}

func evalStringConcat(expr ast.Expr) (string, bool) {
	switch x := expr.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(x.Value)
		return v, err == nil
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		l, lok := evalStringConcat(x.X)
		r, rok := evalStringConcat(x.Y)
		if !lok || !rok {
			return "", false
		}
		return l + r, true
	default:
		return "", false
	}
}

// findImplicitGitConfigReadKey detects `"config"` followed immediately by a single dotted
// git config key literal (e.g. `remote.origin.url`, `core.bare`) with no value argument
// after it (distinguishing `git config key` reads from `git config key value` writes).
func findImplicitGitConfigReadKey(lits []string) string {
	for i := 0; i+1 < len(lits); i++ {
		if lits[i] != "config" {
			continue
		}
		next := lits[i+1]
		if strings.HasPrefix(next, "-") || !strings.Contains(next, ".") {
			continue
		}
		// Only treat as an implicit read when no extra value literal immediately follows.
		if i+2 == len(lits) {
			return next
		}
	}
	return ""
}

func TestPolicyGuardrail_LocalGitConfigAST_RepoScan(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	roots := []string{"cmd", "internal"}
	var all []localGitConfigViolation
	matchedAllow := make(map[string]bool)

	for _, sub := range roots {
		base := filepath.Join(repoRoot, sub)
		if _, err := os.Stat(base); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			vs, matched, err := scanBareGitConfigReadSource(rel, raw, reviewedGitConfigReadAllowlist)
			if err != nil {
				return fmt.Errorf("parse %s: %w", rel, err)
			}
			all = append(all, vs...)
			for k := range matched {
				matchedAllow[k] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", sub, err)
		}
	}
	if len(all) > 0 {
		var lines []string
		for _, v := range all {
			lines = append(lines, v.String())
		}
		t.Fatalf("found bare git config read without --local across cmd/internal:\n%s", strings.Join(lines, "\n"))
	}
	for k := range reviewedGitConfigReadAllowlist {
		if !matchedAllow[k] {
			t.Fatalf("stale reviewedGitConfigReadAllowlist entry %q no longer matches any bare git config read; remove it", k)
		}
	}
}

func TestPolicyGuardrail_LocalGitConfigAST_RedToGreen(t *testing.T) {
	redCases := []struct {
		name string
		src  string
	}{
		{
			name: "bare exec.Command git config --get",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "--get", "remote.origin.url")
}
`,
		},
		{
			name: "non-literal binary exec.Command(gitBin, config, --get)",
			src: `package sample
import "os/exec"
func bad(gitBin string) {
	_ = exec.Command(gitBin, "config", "--get", "remote.origin.url")
}
`,
		},
		{
			name: "nested append([]string{config}, --get, key)",
			src: `package sample
func bad(key string) []string {
	return append([]string{"config"}, "--get", key)
}
`,
		},
		{
			name: "split assembly across statements",
			src: `package sample
func bad(key string) []string {
	args := []string{"config"}
	args = append(args, "--get-all", key)
	return args
}
`,
		},
		{
			name: "bare git config --list",
			src: `package sample
func bad(src interface{ gitBaseArgs(...string) []string }) {
	_ = src.gitBaseArgs("config", "--list")
}
`,
		},
		{
			name: "bare git config --get-colorbool",
			src: `package sample
func bad(args []string) []string {
	return append(args, "config", "--get-colorbool", "color.ui")
}
`,
		},
		{
			name: "implicit git config dotted key read",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "remote.origin.url")
}
`,
		},
	}
	for _, tc := range redCases {
		t.Run("red/"+tc.name, func(t *testing.T) {
			vs, _, err := scanBareGitConfigReadSource("internal/sample/synthetic_red.go", tc.src, nil)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			if len(vs) != 1 {
				t.Fatalf("expected exactly 1 violation for %s, got %d (%v)", tc.name, len(vs), vs)
			}
			if !strings.Contains(vs[0].String(), "--local") || !strings.Contains(vs[0].String(), "security.ExtractRepoRemoteURLs") {
				t.Fatalf("expected self-healing remediation message, got: %s", vs[0].String())
			}
		})
	}

	greenCases := []struct {
		name      string
		src       string
		allowlist map[string]string
	}{
		{
			name: "exec.Command with --local",
			src: `package sample
import "os/exec"
func good() {
	_ = exec.Command("git", "config", "--local", "--get", "remote.origin.url")
}
`,
		},
		{
			name: "split assembly with --local",
			src: `package sample
func good(key string) []string {
	args := []string{"config", "--local"}
	args = append(args, "--get", key)
	return args
}
`,
		},
		{
			name: "explicitly reviewed allowlist entry",
			src: `package sample
func resolveGitCommentPrefix(args []string, key string) []string {
	return append(args, "config", "--get", key)
}
`,
			allowlist: map[string]string{
				"internal/sample/synthetic_green.go:resolveGitCommentPrefix": "reviewed test exemption",
			},
		},
	}
	for _, tc := range greenCases {
		t.Run("green/"+tc.name, func(t *testing.T) {
			vs, _, err := scanBareGitConfigReadSource("internal/sample/synthetic_green.go", tc.src, tc.allowlist)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			if len(vs) != 0 {
				t.Fatalf("expected 0 violations for %s, got %v", tc.name, vs)
			}
		})
	}
}

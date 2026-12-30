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
		"%s:%d (%s): %s without explicit `--local` or `--file`/`-f`; pass `--local` (or route via security.ExtractRepoRemoteURLs) to prevent global/system git config leakage",
		v.File, v.Line, v.FuncName, v.Reason,
	)
}

// reviewedGitConfigAllowlist lists the only reviewed production functions permitted to
// invoke `git config` without `--local` or `--file`/`-f` (keyed by `<repo-relative-slash-path>:<funcName>`).
// Every entry is asserted to remain live so stale exemptions fail closed.
var reviewedGitConfigAllowlist = map[string]string{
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

	// Blanket per-invocation allowlist rule: every `git config` invocation in production
	// code (regardless of flags, subcommands, or key literals) must explicitly carry
	// `--local`, `--file`, `--file=`, or `-f` after `"config"` within that same invocation,
	// or belong to reviewedGitConfigAllowlist.
	var checkFunc func(funcName string, body *ast.BlockStmt)
	checkFunc = func(funcName string, body *ast.BlockStmt) {
		if body == nil {
			return
		}
		key := filepath.ToSlash(relFile) + ":" + funcName
		varTokens := make(map[string][]string)
		var walkExpr func(e ast.Expr)
		var walkStmt func(s ast.Stmt)

		checkCall := func(call *ast.CallExpr) {
			tokens := evalArgTokensList(call.Args, varTokens)
			cfgIdx := -1
			for i, tok := range tokens {
				if tok == "config" {
					cfgIdx = i
					break
				}
			}
			if cfgIdx < 0 {
				return
			}
			if hasConfigScopeFlag(tokens[cfgIdx+1:]) {
				return
			}
			if allowlist != nil {
				if _, ok := allowlist[key]; ok {
					matchedAllow[key] = true
					return
				}
			}
			violations = append(violations, localGitConfigViolation{
				File:     filepath.ToSlash(relFile),
				Line:     fset.Position(call.Pos()).Line,
				FuncName: funcName,
				Reason:   "unscoped `git config` invocation",
			})
		}

		walkExpr = func(e ast.Expr) {
			if e == nil {
				return
			}
			ast.Inspect(e, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.FuncLit:
					checkFunc(funcName, node.Body)
					return false
				case *ast.CallExpr:
					if isGitInvocationCall(node) {
						checkCall(node)
						// Outer invocation already flattened nested helpers (e.g. gitBaseArgs).
						return false
					}
				}
				return true
			})
		}

		walkStmt = func(s ast.Stmt) {
			if s == nil {
				return
			}
			switch stmt := s.(type) {
			case *ast.BlockStmt:
				for _, sub := range stmt.List {
					walkStmt(sub)
				}
			case *ast.AssignStmt:
				for _, rhs := range stmt.Rhs {
					walkExpr(rhs)
				}
				if len(stmt.Lhs) == len(stmt.Rhs) {
					for i, lhs := range stmt.Lhs {
						if ident, ok := lhs.(*ast.Ident); ok && ident.Name != "_" {
							varTokens[ident.Name] = evalArgTokens(stmt.Rhs[i], varTokens)
						}
					}
				}
			case *ast.DeclStmt:
				if gen, ok := stmt.Decl.(*ast.GenDecl); ok {
					for _, spec := range gen.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok {
							for i, val := range vs.Values {
								walkExpr(val)
								if i < len(vs.Names) && vs.Names[i].Name != "_" {
									varTokens[vs.Names[i].Name] = evalArgTokens(val, varTokens)
								}
							}
						}
					}
				}
			case *ast.ExprStmt:
				walkExpr(stmt.X)
			case *ast.ReturnStmt:
				for _, r := range stmt.Results {
					walkExpr(r)
				}
			case *ast.DeferStmt:
				walkExpr(stmt.Call)
			case *ast.GoStmt:
				walkExpr(stmt.Call)
			case *ast.IfStmt:
				walkStmt(stmt.Init)
				walkExpr(stmt.Cond)
				walkStmt(stmt.Body)
				walkStmt(stmt.Else)
			case *ast.ForStmt:
				walkStmt(stmt.Init)
				walkExpr(stmt.Cond)
				walkStmt(stmt.Post)
				walkStmt(stmt.Body)
			case *ast.RangeStmt:
				walkExpr(stmt.X)
				walkStmt(stmt.Body)
			case *ast.SwitchStmt:
				walkStmt(stmt.Init)
				walkExpr(stmt.Tag)
				walkStmt(stmt.Body)
			case *ast.TypeSwitchStmt:
				walkStmt(stmt.Init)
				walkStmt(stmt.Assign)
				walkStmt(stmt.Body)
			case *ast.CaseClause:
				for _, sub := range stmt.Body {
					walkStmt(sub)
				}
			case *ast.SelectStmt:
				walkStmt(stmt.Body)
			case *ast.CommClause:
				walkStmt(stmt.Comm)
				for _, sub := range stmt.Body {
					walkStmt(sub)
				}
			case *ast.LabeledStmt:
				walkStmt(stmt.Stmt)
			}
		}

		walkStmt(body)
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		checkFunc(fn.Name.Name, fn.Body)
	}
	return violations, matchedAllow, nil
}

func hasConfigScopeFlag(afterConfig []string) bool {
	for _, tok := range afterConfig {
		if tok == "--local" || tok == "--file" || tok == "-f" || strings.HasPrefix(tok, "--file=") {
			return true
		}
	}
	return false
}

func isGitInvocationCall(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		switch fn.Name {
		case "gitBaseArgs", "execControlCLI":
			return true
		}
	case *ast.SelectorExpr:
		switch fn.Sel.Name {
		case "Command", "CommandContext", "gitBaseArgs", "execControlCLI":
			return true
		}
	}
	return false
}

func evalArgTokensList(exprs []ast.Expr, varTokens map[string][]string) []string {
	var out []string
	for _, e := range exprs {
		out = append(out, evalArgTokens(e, varTokens)...)
	}
	return out
}

func evalArgTokens(expr ast.Expr, varTokens map[string][]string) []string {
	switch x := expr.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			if val, err := strconv.Unquote(x.Value); err == nil {
				return []string{val}
			}
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			if s, ok := evalStringConcat(x); ok {
				return []string{s}
			}
		}
	case *ast.Ident:
		if toks, ok := varTokens[x.Name]; ok {
			cp := make([]string, len(toks))
			copy(cp, toks)
			return cp
		}
	case *ast.CompositeLit:
		return evalArgTokensList(x.Elts, varTokens)
	case *ast.CallExpr:
		if ident, ok := x.Fun.(*ast.Ident); ok && ident.Name == "append" {
			return evalArgTokensList(x.Args, varTokens)
		}
		if isGitInvocationCall(x) {
			return evalArgTokensList(x.Args, varTokens)
		}
	}
	return nil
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
			vs, matched, err := scanBareGitConfigReadSource(rel, raw, reviewedGitConfigAllowlist)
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
		t.Fatalf("found unscoped git config invocation across cmd/internal:\n%s", strings.Join(lines, "\n"))
	}
	for k := range reviewedGitConfigAllowlist {
		if !matchedAllow[k] {
			t.Fatalf("stale reviewedGitConfigAllowlist entry %q no longer matches any unscoped git config invocation; remove it", k)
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
			name: "non-literal binary and variable key exec.Command(gitBin, config, key)",
			src: `package sample
import "os/exec"
func bad(gitBin, key string) {
	_ = exec.Command(gitBin, "config", key)
}
`,
		},
		{
			name: "split assembly implicit key read",
			src: `package sample
import "os/exec"
func bad(gitBin string) {
	args := []string{"config"}
	args = append(args, "remote.origin.url")
	_ = exec.Command(gitBin, args...)
}
`,
		},
		{
			name: "intervening option before key",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "--type=bool", "core.bare")
}
`,
		},
		{
			name: "bare git config --list via gitBaseArgs",
			src: `package sample
func bad(src interface{ gitBaseArgs(...string) []string }) {
	_ = src.gitBaseArgs("config", "--list")
}
`,
		},
		{
			name: "co-located --local and git push -f do not exempt bare config call",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "--local", "--get", "remote.origin.url")
	_ = exec.Command("git", "push", "-f", "origin", "HEAD")
	_ = exec.Command("git", "config", "--get", "user.email")
}
`,
		},
		{
			name: "git config subcommand syntax without --local",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "get", "remote.origin.url")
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
import "os/exec"
func good(key string) {
	args := []string{"config", "--local"}
	args = append(args, "--get", key)
	_ = exec.Command("git", args...)
}
`,
		},
		{
			name: "exec.CommandContext with --file",
			src: `package sample
import ("context"; "os/exec")
func good(ctx context.Context) {
	_ = exec.CommandContext(ctx, "git", "config", "--no-includes", "--file", "-", "--list", "-z")
}
`,
		},
		{
			name: "explicitly reviewed allowlist entry",
			src: `package sample
import "os/exec"
func resolveGitCommentPrefix(args []string, key string) {
	args = append(args, "config", "--get", key)
	_ = exec.Command("git", args...)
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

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
// invoke or build `git config` args without `--local` or `--file`/`-f` (keyed by
// `<repo-relative-slash-path>:<funcName>`). Every entry is asserted to remain live so
// stale exemptions fail closed.
var reviewedGitConfigAllowlist = map[string]string{
	"internal/task/git_commit_msg.go:resolveGitCommentPrefix": "mirrors `git commit` effective core.commentString/core.commentChar stripping (non-security)",
}

// argFact is a 2-bit flow-sensitive join-semilattice tracking whether a slice/argv
// expression may contain `"config"` and whether any path leaves that `"config"` without
// a subsequent `--local`, `--file`, `--file=`, or `-f` scope flag.
type argFact struct {
	mayConfig   bool
	mayUnscoped bool
}

func (f argFact) appendToken(tok string) argFact {
	if tok == "config" {
		return argFact{mayConfig: true, mayUnscoped: true}
	}
	if f.mayConfig && isConfigScopeFlag(tok) {
		return argFact{mayConfig: true, mayUnscoped: false}
	}
	return f
}

func (f argFact) appendFact(other argFact) argFact {
	if other.mayConfig {
		return argFact{
			mayConfig:   true,
			mayUnscoped: f.mayUnscoped || other.mayUnscoped,
		}
	}
	return f
}

func joinFact(a, b argFact) argFact {
	return argFact{
		mayConfig:   a.mayConfig || b.mayConfig,
		mayUnscoped: a.mayUnscoped || b.mayUnscoped,
	}
}

func cloneFacts(m map[string]argFact) map[string]argFact {
	cp := make(map[string]argFact, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func joinFacts(a, b map[string]argFact) map[string]argFact {
	out := make(map[string]argFact, len(a)+len(b))
	for k, va := range a {
		out[k] = joinFact(va, b[k])
	}
	for k, vb := range b {
		if _, ok := a[k]; !ok {
			out[k] = vb
		}
	}
	return out
}

func isConfigScopeFlag(tok string) bool {
	return tok == "--local" || tok == "--file" || tok == "-f" || strings.HasPrefix(tok, "--file=")
}

func funcReturnsStringSlice(ft *ast.FuncType) bool {
	if ft == nil || ft.Results == nil {
		return false
	}
	for _, field := range ft.Results.List {
		arr, ok := field.Type.(*ast.ArrayType)
		if !ok || arr.Len != nil {
			continue
		}
		if ident, ok := arr.Elt.(*ast.Ident); ok && ident.Name == "string" {
			return true
		}
	}
	return false
}

func scanBareGitConfigReadSource(relFile string, src any, allowlist map[string]string) ([]localGitConfigViolation, map[string]bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relFile, src, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}
	matchedAllow := make(map[string]bool)
	var violations []localGitConfigViolation

	// Blanket per-invocation & builder-return allowlist rule: every `git config` invocation
	// or `[]string` arg builder in production code (regardless of flags, subcommands, or
	// variable keys) must explicitly carry `--local`, `--file`, `--file=`, or `-f` after
	// `"config"` on ALL control-flow paths, or belong to reviewedGitConfigAllowlist.
	var checkFunc func(funcName string, returnsSlice bool, body *ast.BlockStmt, initFacts map[string]argFact)
	checkFunc = func(funcName string, returnsSlice bool, body *ast.BlockStmt, initFacts map[string]argFact) {
		if body == nil {
			return
		}
		key := filepath.ToSlash(relFile) + ":" + funcName

		recordViolation := func(pos token.Pos, reason string) {
			if allowlist != nil {
				if _, ok := allowlist[key]; ok {
					matchedAllow[key] = true
					return
				}
			}
			violations = append(violations, localGitConfigViolation{
				File:     filepath.ToSlash(relFile),
				Line:     fset.Position(pos).Line,
				FuncName: funcName,
				Reason:   reason,
			})
		}

		var walkExpr func(e ast.Expr, facts map[string]argFact)
		var walkStmt func(s ast.Stmt, facts map[string]argFact) map[string]argFact

		walkExpr = func(e ast.Expr, facts map[string]argFact) {
			if e == nil {
				return
			}
			ast.Inspect(e, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.FuncLit:
					// Propagate outer lexical facts into closures so captured unscoped slices are caught.
					checkFunc(funcName, funcReturnsStringSlice(node.Type), node.Body, cloneFacts(facts))
					return false
				case *ast.CallExpr:
					if isGitInvocationCall(node) {
						if fact := evalArgFactList(node.Args, facts); fact.mayUnscoped {
							recordViolation(node.Pos(), "unscoped `git config` invocation")
						}
						// Outer invocation already flattened nested helpers (e.g. gitBaseArgs).
						return false
					}
				}
				return true
			})
		}

		walkStmt = func(s ast.Stmt, facts map[string]argFact) map[string]argFact {
			if s == nil {
				return facts
			}
			switch stmt := s.(type) {
			case *ast.BlockStmt:
				cur := facts
				for _, sub := range stmt.List {
					cur = walkStmt(sub, cur)
				}
				return cur
			case *ast.AssignStmt:
				for _, rhs := range stmt.Rhs {
					walkExpr(rhs, facts)
				}
				if len(stmt.Lhs) == len(stmt.Rhs) {
					next := cloneFacts(facts)
					for i, lhs := range stmt.Lhs {
						if ident, ok := lhs.(*ast.Ident); ok && ident.Name != "_" {
							next[ident.Name] = evalArgFact(stmt.Rhs[i], facts)
						}
					}
					return next
				}
				return facts
			case *ast.DeclStmt:
				if gen, ok := stmt.Decl.(*ast.GenDecl); ok {
					next := cloneFacts(facts)
					for _, spec := range gen.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok {
							for i, val := range vs.Values {
								walkExpr(val, next)
								if i < len(vs.Names) && vs.Names[i].Name != "_" {
									next[vs.Names[i].Name] = evalArgFact(val, next)
								}
							}
						}
					}
					return next
				}
				return facts
			case *ast.ExprStmt:
				walkExpr(stmt.X, facts)
				return facts
			case *ast.ReturnStmt:
				for _, r := range stmt.Results {
					walkExpr(r, facts)
					if returnsSlice {
						if fact := evalArgFact(r, facts); fact.mayUnscoped {
							recordViolation(r.Pos(), "unscoped `git config` arg builder return")
						}
					}
				}
				return facts
			case *ast.DeferStmt:
				walkExpr(stmt.Call, facts)
				return facts
			case *ast.GoStmt:
				walkExpr(stmt.Call, facts)
				return facts
			case *ast.IfStmt:
				base := walkStmt(stmt.Init, cloneFacts(facts))
				walkExpr(stmt.Cond, base)
				thenFacts := walkStmt(stmt.Body, cloneFacts(base))
				elseFacts := cloneFacts(base)
				if stmt.Else != nil {
					elseFacts = walkStmt(stmt.Else, elseFacts)
				}
				return joinFacts(thenFacts, elseFacts)
			case *ast.ForStmt:
				// Statement order: Init -> Cond -> Body -> Post (never apply Post before Body).
				base := walkStmt(stmt.Init, cloneFacts(facts))
				walkExpr(stmt.Cond, base)
				afterBody := walkStmt(stmt.Body, cloneFacts(base))
				afterPost := walkStmt(stmt.Post, cloneFacts(afterBody))
				// Merge 0-iteration path (`base`) with 1+-iteration path (`afterPost`).
				return joinFacts(base, afterPost)
			case *ast.RangeStmt:
				walkExpr(stmt.X, facts)
				afterBody := walkStmt(stmt.Body, cloneFacts(facts))
				return joinFacts(facts, afterBody)
			case *ast.SwitchStmt:
				base := walkStmt(stmt.Init, cloneFacts(facts))
				walkExpr(stmt.Tag, base)
				return walkSwitchCases(stmt.Body, base, walkStmt)
			case *ast.TypeSwitchStmt:
				base := walkStmt(stmt.Init, cloneFacts(facts))
				base = walkStmt(stmt.Assign, base)
				return walkSwitchCases(stmt.Body, base, walkStmt)
			case *ast.SelectStmt:
				return walkSelectCases(stmt.Body, facts, walkStmt)
			case *ast.LabeledStmt:
				return walkStmt(stmt.Stmt, facts)
			}
			return facts
		}

		walkStmt(body, cloneFacts(initFacts))
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		checkFunc(fn.Name.Name, funcReturnsStringSlice(fn.Type), fn.Body, nil)
	}
	return violations, matchedAllow, nil
}

func walkSwitchCases(body *ast.BlockStmt, base map[string]argFact, walkStmt func(ast.Stmt, map[string]argFact) map[string]argFact) map[string]argFact {
	if body == nil || len(body.List) == 0 {
		return base
	}
	var merged map[string]argFact
	hasDefault := false
	for _, s := range body.List {
		cc, ok := s.(*ast.CaseClause)
		if !ok {
			continue
		}
		if len(cc.List) == 0 {
			hasDefault = true
		}
		branch := cloneFacts(base)
		for _, sub := range cc.Body {
			branch = walkStmt(sub, branch)
		}
		if merged == nil {
			merged = branch
		} else {
			merged = joinFacts(merged, branch)
		}
	}
	if merged == nil {
		return base
	}
	if !hasDefault {
		merged = joinFacts(base, merged)
	}
	return merged
}

func walkSelectCases(body *ast.BlockStmt, base map[string]argFact, walkStmt func(ast.Stmt, map[string]argFact) map[string]argFact) map[string]argFact {
	if body == nil || len(body.List) == 0 {
		return base
	}
	var merged map[string]argFact
	for _, s := range body.List {
		cc, ok := s.(*ast.CommClause)
		if !ok {
			continue
		}
		branch := walkStmt(cc.Comm, cloneFacts(base))
		for _, sub := range cc.Body {
			branch = walkStmt(sub, branch)
		}
		if merged == nil {
			merged = branch
		} else {
			merged = joinFacts(merged, branch)
		}
	}
	if merged == nil {
		return base
	}
	return merged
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

func evalArgFactList(exprs []ast.Expr, facts map[string]argFact) argFact {
	var cur argFact
	for _, e := range exprs {
		cur = appendExprFact(cur, e, facts)
	}
	return cur
}

func evalArgFact(expr ast.Expr, facts map[string]argFact) argFact {
	return appendExprFact(argFact{}, expr, facts)
}

func appendExprFact(cur argFact, expr ast.Expr, facts map[string]argFact) argFact {
	switch x := expr.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			if val, err := strconv.Unquote(x.Value); err == nil {
				return cur.appendToken(val)
			}
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			if s, ok := evalStringConcat(x); ok {
				return cur.appendToken(s)
			}
		}
	case *ast.Ident:
		if f, ok := facts[x.Name]; ok {
			return cur.appendFact(f)
		}
	case *ast.CompositeLit:
		for _, elt := range x.Elts {
			cur = appendExprFact(cur, elt, facts)
		}
		return cur
	case *ast.CallExpr:
		if ident, ok := x.Fun.(*ast.Ident); ok && ident.Name == "append" {
			for _, a := range x.Args {
				cur = appendExprFact(cur, a, facts)
			}
			return cur
		}
		if isGitInvocationCall(x) {
			for _, a := range x.Args {
				cur = appendExprFact(cur, a, facts)
			}
			return cur
		}
	}
	return cur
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
		{
			name: "for-loop post-statement --local does not retroactively scope body call",
			src: `package sample
import "os/exec"
func bad() {
	args := []string{"config"}
	for i := 0; i < 1; i, args = i+1, append(args, "--local") {
		_ = exec.Command("git", args...)
	}
}
`,
		},
		{
			name: "conditional branch-local --local does not exempt fallthrough call",
			src: `package sample
import "os/exec"
func bad(cond bool) {
	args := []string{"config"}
	if cond {
		args = append(args, "--local")
	}
	_ = exec.Command("git", args...)
}
`,
		},
		{
			name: "closure capturing outer unscoped config slice",
			src: `package sample
import "os/exec"
func bad() {
	args := []string{"config", "user.email"}
	run := func() {
		_ = exec.Command("git", args...)
	}
	run()
}
`,
		},
		{
			name: "helper returning unscoped git config args",
			src: `package sample
import "os/exec"
func gitConfigArgs(key string) []string {
	return []string{"config", "--get", key}
}
func bad() {
	_ = exec.Command("git", gitConfigArgs("user.email")...)
}
`,
		},
		{
			name: "execControlCLI path with unscoped git config",
			src: `package sample
func bad(m interface{ execControlCLI(string, []string) }) {
	m.execControlCLI("git", []string{"config", "--get", "user.email"})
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
			name: "if-else scoping on every branch",
			src: `package sample
import "os/exec"
func good(cond bool, path string) {
	args := []string{"config"}
	if cond {
		args = append(args, "--local")
	} else {
		args = append(args, "--file", path)
	}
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

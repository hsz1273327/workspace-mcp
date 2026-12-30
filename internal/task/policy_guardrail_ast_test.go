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
		"%s:%d (%s): %s without immediate sibling `--local` or `--file`/`-f`; pass `--local` in the same call/slice literal (or route via security.ExtractRepoRemoteURLs) to prevent global/system git config leakage",
		v.File, v.Line, v.FuncName, v.Reason,
	)
}

// reviewedGitConfigAllowlist lists the only reviewed production functions permitted to
// contain a bare `"config"` literal outside `filepath.Join` / `flag.*` without an
// immediate sibling `--local` or `--file`/`-f` scope flag (keyed by
// `<repo-relative-slash-path>:<funcName>`). Every entry is asserted to remain live so
// stale exemptions fail closed.
var reviewedGitConfigAllowlist = map[string]string{
	"internal/task/git_commit_msg.go:resolveGitCommentPrefix":     "mirrors `git commit` effective core.commentString/core.commentChar stripping (non-security)",
	"internal/security/safefs_unix.go:isSameAsGitConfigFD":        "checks .git/config and .git/config.worktree inode aliases under DenyGitMetadata (not a git CLI call)",
	"internal/security/safefs_windows.go:isSameAsGitConfigHandle": "checks .git/config and .git/config.worktree file-ID aliases under DenyGitMetadata (not a git CLI call)",
}

func isConfigScopeFlag(tok string) bool {
	return tok == "--local" || tok == "--file" || tok == "-f" || strings.HasPrefix(tok, "--file=")
}

func isConflictingConfigScopeFlag(tok string) bool {
	return tok == "--global" || tok == "--system"
}

func isAllowedPreScopeConfigOption(tok string) bool {
	return tok == "--no-includes"
}

func isExemptNonGitCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch pkg.Name {
	case "filepath", "path":
		return sel.Sel.Name == "Join"
	case "flag":
		return sel.Sel.Name == "StringVar" || sel.Sel.Name == "String"
	}
	return false
}

// hasImmediateSiblingScopeFlag returns true iff `exprs` contains an explicit scope
// selector (`--local`, `--file`, `--file=`, or `-f`) in the immediate option prefix
// right after `"config"` at `idx` (allowing only zero-arg prefix flags such as
// `--no-includes` beforehand, never after positional operands or value-taking options),
// and does not contain conflicting `--global`/`--system` flags in the same list.
func hasImmediateSiblingScopeFlag(exprs []ast.Expr, idx int, consts map[string]string) bool {
	for i := idx + 1; i < len(exprs); i++ {
		if s, ok := evalConstString(exprs[i], consts); ok && isConflictingConfigScopeFlag(s) {
			return false
		}
	}
	for i := idx + 1; i < len(exprs); i++ {
		s, ok := evalConstString(exprs[i], consts)
		if !ok {
			return false
		}
		if isConfigScopeFlag(s) {
			return true
		}
		if isAllowedPreScopeConfigOption(s) {
			continue
		}
		return false
	}
	return false
}

func collectStringConsts(file *ast.File) map[string]string {
	consts := make(map[string]string)
	var specs []*ast.ValueSpec
	ast.Inspect(file, func(n ast.Node) bool {
		gen, ok := n.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			return true
		}
		for _, s := range gen.Specs {
			if vs, ok := s.(*ast.ValueSpec); ok {
				specs = append(specs, vs)
			}
		}
		return true
	})
	// Resolve chained string const declarations (e.g. `const a = "con"; const b = "fig"; const c = a + b`) to a fixpoint.
	for changed := true; changed; {
		changed = false
		for _, vs := range specs {
			for i, name := range vs.Names {
				if name.Name == "_" || i >= len(vs.Values) {
					continue
				}
				if _, exists := consts[name.Name]; exists {
					continue
				}
				if val, ok := evalConstString(vs.Values[i], consts); ok {
					consts[name.Name] = val
					changed = true
				}
			}
		}
	}
	return consts
}

func evalConstString(expr ast.Expr, consts map[string]string) (string, bool) {
	switch x := expr.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(x.Value)
		return v, err == nil
	case *ast.Ident:
		if consts != nil {
			v, ok := consts[x.Name]
			return v, ok
		}
		return "", false
	case *ast.ParenExpr:
		return evalConstString(x.X, consts)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		l, lok := evalConstString(x.X, consts)
		r, rok := evalConstString(x.Y, consts)
		if !lok || !rok {
			return "", false
		}
		return l + r, true
	default:
		return "", false
	}
}

// scanBareGitConfigReadSource enforces a zero-dataflow, fail-closed syntactic invariant:
// any constant `"config"` expression anywhere in a production file (package-level or
// inside any function, branch, loop, closure, switch, or channel send, including folded
// `const` identifiers and string concatenations) is rejected unless it is a direct arg
// of `filepath.Join`/`path.Join`/`flag.String*`, has an immediate option-prefix sibling
// `--local`/`--file`/`-f` after `"config"` in the SAME CallExpr or CompositeLit (with no
// conflicting `--global`/`--system`), or its enclosing `file:funcName` is in the
// live-checked allowlist.
func scanBareGitConfigReadSource(relFile string, src any, allowlist map[string]string) ([]localGitConfigViolation, map[string]bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relFile, src, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}
	consts := collectStringConsts(file)
	slashFile := filepath.ToSlash(relFile)
	matchedAllow := make(map[string]bool)
	var violations []localGitConfigViolation

	record := func(pos token.Pos, funcName string) {
		key := slashFile + ":" + funcName
		if allowlist != nil {
			if _, ok := allowlist[key]; ok {
				matchedAllow[key] = true
				return
			}
		}
		violations = append(violations, localGitConfigViolation{
			File:     slashFile,
			Line:     fset.Position(pos).Line,
			FuncName: funcName,
			Reason:   "unscoped `\"config\"` literal",
		})
	}

	// Track which `"config"` AST nodes are already validated by an enclosing CallExpr or
	// CompositeLit so we never double-report or miss standalone literals.
	validated := make(map[ast.Node]bool)

	var walk func(n ast.Node, funcName string)
	walk = func(n ast.Node, funcName string) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.ImportSpec:
			return
		case *ast.Field:
			// Skip struct tags (`json:"config"`) while still inspecting field types.
			walk(node.Type, funcName)
			return
		case *ast.FuncDecl:
			name := "<func>"
			if node.Name != nil {
				name = node.Name.Name
			}
			if node.Body != nil {
				walk(node.Body, name)
			}
			return
		case *ast.CallExpr:
			if isExemptNonGitCall(node) {
				for _, arg := range node.Args {
					if s, ok := evalConstString(arg, consts); ok && s == "config" {
						validated[arg] = true
					}
				}
				break
			}
			for i, arg := range node.Args {
				if s, ok := evalConstString(arg, consts); ok && s == "config" {
					validated[arg] = true
					if !hasImmediateSiblingScopeFlag(node.Args, i, consts) {
						record(arg.Pos(), funcName)
					}
				}
			}
		case *ast.CompositeLit:
			for i, elt := range node.Elts {
				if s, ok := evalConstString(elt, consts); ok && s == "config" {
					validated[elt] = true
					if !hasImmediateSiblingScopeFlag(node.Elts, i, consts) {
						record(elt.Pos(), funcName)
					}
				}
			}
		case *ast.BinaryExpr:
			if validated[node] {
				return
			}
			if s, ok := evalConstString(node, consts); ok && s == "config" {
				record(node.Pos(), funcName)
				return
			}
		case *ast.BasicLit:
			if validated[node] {
				return
			}
			if s, ok := evalConstString(node, consts); ok && s == "config" {
				record(node.Pos(), funcName)
				return
			}
		}

		ast.Inspect(n, func(child ast.Node) bool {
			if child == nil || child == n {
				return true
			}
			walk(child, funcName)
			return false
		})
	}

	walk(file, "<package>")
	return violations, matchedAllow, nil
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
		t.Fatalf("found unscoped git config literal across cmd/internal:\n%s", strings.Join(lines, "\n"))
	}
	for k := range reviewedGitConfigAllowlist {
		if !matchedAllow[k] {
			t.Fatalf("stale reviewedGitConfigAllowlist entry %q no longer matches any unscoped config literal; remove it", k)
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
			name: "non-literal binary and variable key",
			src: `package sample
import "os/exec"
func bad(gitBin, key string) {
	_ = exec.Command(gitBin, "config", key)
}
`,
		},
		{
			name: "split assembly without immediate sibling --local",
			src: `package sample
import "os/exec"
func bad(gitBin string) {
	args := []string{"config"}
	args = append(args, "--local", "remote.origin.url")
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
			name: "trailing --local after positional operand",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "--get", "user.email", "--local")
}
`,
		},
		{
			name: "scope token consumed as option value (--default --local)",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "--default", "--local", "user.email")
}
`,
		},
		{
			name: "conflicting --global alongside --local",
			src: `package sample
import "os/exec"
func bad() {
	_ = exec.Command("git", "config", "--local", "--global", "--get", "user.email")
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
			name: "for-loop back-edge or post-statement mutation",
			src: `package sample
import "os/exec"
func bad() {
	var args []string
	for i := 0; i < 2; i++ {
		_ = exec.Command("git", args...)
		args = append(args, "config", "--get", "k")
	}
}
`,
		},
		{
			name: "conditional branch-local --local",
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
			name: "closure capturing outer slice mutated after definition",
			src: `package sample
import "os/exec"
func bad() {
	var args []string
	run := func() { _ = exec.Command("git", args...) }
	args = append(args, "config", "--get", "user.email")
	run()
}
`,
		},
		{
			name: "named return bare return builder",
			src: `package sample
func gitConfigArgs(key string) (args []string) {
	args = append(args, "config", "--get", key)
	return
}
`,
		},
		{
			name: "switch fallthrough unscoped config",
			src: `package sample
import "os/exec"
func bad(x int) {
	args := []string{"config", "--local"}
	switch x {
	case 1:
		args = append(args, "config")
		fallthrough
	default:
		_ = exec.Command("git", args...)
	}
}
`,
		},
		{
			name: "channel send in select with unscoped config",
			src: `package sample
import "os/exec"
func bad(ch chan *exec.Cmd) {
	select {
	case ch <- exec.Command("git", "config", "--get", "user.email"):
	}
}
`,
		},
		{
			name: "package-level const or string concat obfuscation",
			src: `package sample
const cfgCmd = "con" + "fig"
`,
		},
		{
			name: "split const identifier concatenation",
			src: `package sample
import "os/exec"
const a = "con"
const b = "fig"
func bad() {
	_ = exec.Command("git", a+b, "--get", "remote.origin.url")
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
			name: "exec.Command with immediate --local",
			src: `package sample
import "os/exec"
func good() {
	_ = exec.Command("git", "config", "--local", "--get", "remote.origin.url")
}
`,
		},
		{
			name: "slice literal with immediate --local",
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
			name: "exec.CommandContext with immediate --no-includes --file",
			src: `package sample
import ("context"; "os/exec")
func good(ctx context.Context) {
	_ = exec.CommandContext(ctx, "git", "config", "--no-includes", "--file", "-", "--list", "-z")
}
`,
		},
		{
			name: "non-git filepath.Join and flag.StringVar",
			src: `package sample
import ("flag"; "path/filepath")
func good(dir string) string {
	var p string
	flag.StringVar(&p, "config", "", "config path")
	return filepath.Join(dir, "config")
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

	t.Run("stale allowlist entry is detected as unmatched", func(t *testing.T) {
		src := `package sample
import "os/exec"
func good() {
	_ = exec.Command("git", "config", "--local", "--get", "remote.origin.url")
}
`
		staleKey := "internal/sample/synthetic_stale.go:good"
		vs, matched, err := scanBareGitConfigReadSource("internal/sample/synthetic_stale.go", src, map[string]string{
			staleKey: "obsolete exemption",
		})
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		if len(vs) != 0 {
			t.Fatalf("expected 0 violations, got %v", vs)
		}
		if matched[staleKey] {
			t.Fatalf("expected stale allowlist entry %q to remain unmatched", staleKey)
		}
	})
}

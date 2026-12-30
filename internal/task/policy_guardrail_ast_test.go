package task

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type localGitConfigViolation struct {
	File    string
	Line    int
	Context string
}

func (v localGitConfigViolation) String() string {
	return fmt.Sprintf(
		"%s:%d: bare `git config --get*` without `--local` in %s; pass `--local` (or route via security.ExtractRepoRemoteURLs) to prevent global/system git config leakage, or add an explicit `//Why:` rationale comment if effective config scope is intentionally required",
		v.File, v.Line, v.Context,
	)
}

var gitConfigGetFlags = map[string]bool{
	"--get":          true,
	"--get-all":      true,
	"--get-regexp":   true,
	"--get-urlmatch": true,
}

func scanBareGitConfigGetSource(filename string, src any) ([]localGitConfigViolation, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var violations []localGitConfigViolation
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			label, args := matchGitConfigArgCall(node)
			if label == "" {
				return true
			}
			if hasBareGitConfigGet(args) && !hasAdjacentWhyComment(fset, file.Comments, node.Pos()) {
				violations = append(violations, localGitConfigViolation{
					File:    filename,
					Line:    fset.Position(node.Pos()).Line,
					Context: label,
				})
			}
		case *ast.CompositeLit:
			if !isStringSliceLit(node) {
				return true
			}
			if hasBareGitConfigGet(node.Elts) && !hasAdjacentWhyComment(fset, file.Comments, node.Pos()) {
				violations = append(violations, localGitConfigViolation{
					File:    filename,
					Line:    fset.Position(node.Pos()).Line,
					Context: "[]string{...}",
				})
			}
		}
		return true
	})
	return violations, nil
}

func matchGitConfigArgCall(call *ast.CallExpr) (string, []ast.Expr) {
	if call == nil || len(call.Args) == 0 {
		return "", nil
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		if fn.Name == "append" || fn.Name == "gitBaseArgs" {
			return fn.Name + "(...)", call.Args
		}
	case *ast.SelectorExpr:
		switch fn.Sel.Name {
		case "gitBaseArgs":
			return "gitBaseArgs(...)", call.Args
		case "Command":
			if len(call.Args) >= 2 && isStringLiteralValue(call.Args[0], "git") {
				return `exec.Command("git", ...)`, call.Args[1:]
			}
		case "CommandContext":
			if len(call.Args) >= 3 && isStringLiteralValue(call.Args[1], "git") {
				return `exec.CommandContext(ctx, "git", ...)`, call.Args[2:]
			}
		}
	}
	return "", nil
}

func isStringSliceLit(lit *ast.CompositeLit) bool {
	arr, ok := lit.Type.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	ident, ok := arr.Elt.(*ast.Ident)
	return ok && ident.Name == "string"
}

func isStringLiteralValue(expr ast.Expr, want string) bool {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	val, err := strconv.Unquote(lit.Value)
	return err == nil && val == want
}

func hasBareGitConfigGet(exprs []ast.Expr) bool {
	var hasConfig, hasGet, hasLocal bool
	for _, expr := range exprs {
		lit, ok := expr.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			continue
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			continue
		}
		switch {
		case val == "config":
			hasConfig = true
		case gitConfigGetFlags[val]:
			hasGet = true
		case val == "--local":
			hasLocal = true
		}
	}
	return hasConfig && hasGet && !hasLocal
}

// hasAdjacentWhyComment checks whether a `//Why:` (or `// Why:`) rationale comment appears
// on the same line or directly precedes the node (contiguous comment block ending within
// 1 line above nodePos).
func hasAdjacentWhyComment(fset *token.FileSet, groups []*ast.CommentGroup, nodePos token.Pos) bool {
	nodeLine := fset.Position(nodePos).Line
	for _, cg := range groups {
		startLine := fset.Position(cg.Pos()).Line
		endLine := fset.Position(cg.End()).Line
		if endLine < nodeLine-1 || startLine > nodeLine {
			continue
		}
		for _, c := range cg.List {
			lower := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(c.Text, "//")))
			if strings.HasPrefix(lower, "why:") {
				return true
			}
		}
	}
	return false
}

func TestPolicyGuardrail_LocalGitConfigAST_RepoScan(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/task dir: %v", err)
	}
	var all []localGitConfigViolation
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		vs, err := scanBareGitConfigGetSource(filepath.Clean(name), nil)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		all = append(all, vs...)
	}
	if len(all) > 0 {
		var lines []string
		for _, v := range all {
			lines = append(lines, v.String())
		}
		t.Fatalf("found bare git config --get without --local in internal/task:\n%s", strings.Join(lines, "\n"))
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
			name: "bare gitBaseArgs config --get-all",
			src: `package sample
func bad(src interface{ gitBaseArgs(...string) []string }) {
	_ = src.gitBaseArgs("config", "--get-all", "remote.origin.url")
}
`,
		},
		{
			name: "bare append config --get-regexp",
			src: `package sample
func bad(args []string) []string {
	return append(args, "config", "--get-regexp", "^remote\\.")
}
`,
		},
		{
			name: "bare string slice literal config --get",
			src: `package sample
func bad() []string {
	return []string{"config", "--get", "remote.origin.url"}
}
`,
		},
	}
	for _, tc := range redCases {
		t.Run("red/"+tc.name, func(t *testing.T) {
			vs, err := scanBareGitConfigGetSource("synthetic_red.go", tc.src)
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
		name string
		src  string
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
			name: "gitBaseArgs with --local",
			src: `package sample
func good(src interface{ gitBaseArgs(...string) []string }) {
	_ = src.gitBaseArgs("config", "--local", "--get", "remote.origin.url")
}
`,
		},
		{
			name: "explicit //Why: exemption",
			src: `package sample
func good(args []string, key string) []string {
	//Why: intentionally mirrors git commit effective comment-char config scope.
	return append(args, "config", "--get", key)
}
`,
		},
	}
	for _, tc := range greenCases {
		t.Run("green/"+tc.name, func(t *testing.T) {
			vs, err := scanBareGitConfigGetSource("synthetic_green.go", tc.src)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			if len(vs) != 0 {
				t.Fatalf("expected 0 violations for %s, got %v", tc.name, vs)
			}
		})
	}
}

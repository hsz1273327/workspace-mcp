package guardrail

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	ruleGitPlumbingCLI            = "git-plumbing-cli"
	ruleOversizedByteStateMachine = "oversized-byte-state-machine"
	ruleUnannotatedHandRolled     = "unannotated-hand-rolled-parser"

	//Why: 60 lines is the threshold where a hand-rolled io.Writer or byte-indexing
	// state machine stops being a trivial helper and becomes an unmaintainable parser
	// (e.g. #284 batchBlobPrefixWriter.Write).
	oversizedStateMachineMinLines = 60
)

type violation struct {
	Rule string
	File string
	Line int
	Func string
	Msg  string
}

func (v violation) String() string {
	return fmt.Sprintf("[%s] %s:%d (%s): %s", v.Rule, v.File, v.Line, v.Func, v.Msg)
}

type allowKey struct {
	File string
	Func string
}

// reviewedGitPlumbingAllowlist lists the only production functions permitted to invoke
// banned git plumbing subcommands (ls-files) via CLI. Local //Why: comments cannot
// bypass ruleGitPlumbingCLI; any new entry requires explicit code-review approval here.
var reviewedGitPlumbingAllowlist = map[allowKey]string{
	{File: "internal/subagent/review_shards.go", Func: "Engine.CollectReviewTargetFiles"}:     "working-tree tracked/untracked file discovery via ls-files -z",
	{File: "internal/subagent/review_git.go", Func: "Engine.collectFullRepoInventory"}:        "tracked file inventory for full-repo review",
	{File: "internal/task/git_commit_policy.go", Func: "evaluateGitCommitPolicyWithWarnings"}: "index pathspec inspection for commit policy gate",
	{File: "internal/task/forge_workflow_gate.go", Func: "Manager.verifyCheckpointEvidence"}:  "untracked file check for checkpoint evidence verification",
}

// reviewedByteStateMachineAllowlist lists reviewed production functions permitted to
// exceed oversizedStateMachineMinLines while performing byte-level state-machine scanning.
// Local //Why: comments cannot bypass ruleOversizedByteStateMachine.
var reviewedByteStateMachineAllowlist = map[allowKey]string{
	{File: "internal/preview/resp_guard.go", Func: "boundedRedisConn.observeReplyBytes"}: "bounded RESP reply byte-cap guard on raw Redis TCP stream",
	{File: "internal/runtime/devcontainer_env.go", Func: "expandLocalEnvInStringDepth"}:  "devcontainer ${localEnv:VAR:default} bounded placeholder expander",
	{File: "internal/security/globpolicy.go", Func: "parseSegmentGlob"}:                  "gitignore-style path segment glob compiler",
	{File: "internal/subagent/driver.go", Func: "decodeJSONEscapeLayer"}:                 "byte-offset-preserving JSON escape decoder for secret redaction",
	{File: "internal/task/git_commit_msg.go", Func: "extractCommitMessage"}:              "git commit argv message extractor",
	{File: "internal/workspace/patch_parse.go", Func: "normalizeHunkHeaderCounts"}:       "unified diff hunk-header count normalizer prior to go-gitdiff",
}

var bannedGitPlumbingSubcommands = map[string]struct{}{
	"cat-file": {},
	"ls-tree":  {},
	"ls-files": {},
}

type formatSpec struct {
	name          string
	nameTokens    []string
	vettedImports []string
}

var standardFormatSpecs = []formatSpec{
	{name: "JSON", nameTokens: []string{"json", "jsonc"}, vettedImports: []string{"encoding/json"}},
	{name: "CSV", nameTokens: []string{"csv"}, vettedImports: []string{"encoding/csv"}},
	{name: "YAML", nameTokens: []string{"yaml", "yml"}, vettedImports: []string{"gopkg.in/yaml.v3", "gopkg.in/yaml.v2", "sigs.k8s.io/yaml", "github.com/goccy/go-yaml"}},
	{name: "UnifiedDiff", nameTokens: []string{"unifieddiff", "gitdiff", "diffhunk"}, vettedImports: []string{"github.com/bluekeyes/go-gitdiff/gitdiff"}},
	{name: "Markdown", nameTokens: []string{"markdown", "frontmatter"}, vettedImports: []string{"github.com/yuin/goldmark"}},
	{name: "Shell", nameTokens: []string{"shell", "dotenv"}, vettedImports: []string{"mvdan.cc/sh/v3/syntax", "github.com/google/shlex"}},
	{name: "JWT", nameTokens: []string{"jwt", "jws"}, vettedImports: []string{"github.com/golang-jwt/jwt"}},
	{name: "GitConfig", nameTokens: []string{"gitconfig", "iniconfig"}, vettedImports: []string{"github.com/go-git/go-git/v5"}},
	{name: "TOML", nameTokens: []string{"toml"}, vettedImports: []string{"github.com/BurntSushi/toml", "github.com/pelletier/go-toml"}},
	{name: "XML", nameTokens: []string{"xml"}, vettedImports: []string{"encoding/xml"}},
	{name: "HTML", nameTokens: []string{"html"}, vettedImports: []string{"golang.org/x/net/html", "html/template"}},
}

var parserVerbs = []string{
	"parse", "scan", "probe", "lex", "tokenize", "decode", "unmarshal", "extract", "read",
}

// nonCommandCallPackages are formatting/string/error packages whose call arguments
// are diagnostic strings rather than subprocess argv invocations.
var nonCommandCallPackages = map[string]struct{}{
	"fmt": {}, "errors": {}, "log": {}, "slog": {}, "strings": {},
	"strconv": {}, "regexp": {}, "path": {}, "filepath": {},
}

type scanOptions struct {
	gitAllowlist          map[allowKey]string
	stateMachineAllowlist map[allowKey]string
}

type scanResult struct {
	violations        []violation
	matchedGitAllow   map[allowKey]bool
	matchedStateAllow map[allowKey]bool
}

func scanSource(relPath string, src []byte, opts scanOptions) (scanResult, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return scanResult{}, err
	}
	res := scanResult{
		matchedGitAllow:   make(map[allowKey]bool),
		matchedStateAllow: make(map[allowKey]bool),
	}

	imports := collectImportPaths(file)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		key := allowKey{File: filepath.ToSlash(relPath), Func: formatFuncName(fn)}
		checkGitPlumbingRule(fset, fn, key, opts.gitAllowlist, &res)
		checkOversizedByteStateMachineRule(fset, fn, key, imports, opts.stateMachineAllowlist, &res)
		checkUnannotatedHandRolledRule(fset, file, fn, key, imports, &res)
	}
	return res, nil
}

func collectImportPaths(file *ast.File) map[string]string {
	imports := make(map[string]string, len(file.Imports))
	for _, imp := range file.Imports {
		pathVal, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := defaultImportAlias(pathVal)
		if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "." && imp.Name.Name != "_" {
			alias = imp.Name.Name
		}
		imports[pathVal] = alias
	}
	return imports
}

// Why: Go module paths with major-version suffixes (e.g. gopkg.in/yaml.v3,
// github.com/go-git/go-git/v5) do not use the literal last path segment as the
// package identifier; normalize common Go versioning conventions so vetted
// library calls are recognized without requiring explicit import aliases.
func defaultImportAlias(importPath string) string {
	parts := strings.Split(importPath, "/")
	last := parts[len(parts)-1]
	if len(last) >= 2 && last[0] == 'v' {
		if _, err := strconv.Atoi(last[1:]); err == nil && len(parts) >= 2 {
			last = parts[len(parts)-2]
		}
	}
	if dot := strings.LastIndex(last, ".v"); dot > 0 {
		if _, err := strconv.Atoi(last[dot+2:]); err == nil {
			last = last[:dot]
		}
	}
	if strings.HasPrefix(last, "go-") && len(last) > 3 {
		last = strings.TrimPrefix(last, "go-")
	}
	return last
}

func formatFuncName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	if recvType := exprBaseIdent(fn.Recv.List[0].Type); recvType != "" {
		return recvType + "." + fn.Name.Name
	}
	return fn.Name.Name
}

func exprBaseIdent(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return exprBaseIdent(t.X)
	case *ast.IndexExpr:
		return exprBaseIdent(t.X)
	case *ast.IndexListExpr:
		return exprBaseIdent(t.X)
	default:
		return ""
	}
}

func checkGitPlumbingRule(fset *token.FileSet, fn *ast.FuncDecl, key allowKey, allowlist map[allowKey]string, res *scanResult) {
	type hit struct {
		line int
		cmd  string
	}
	var hits []hit
	seen := make(map[string]bool)

	record := func(lit *ast.BasicLit) {
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			return
		}
		if _, banned := bannedGitPlumbingSubcommands[val]; !banned {
			return
		}
		line := fset.Position(lit.Pos()).Line
		dedup := fmt.Sprintf("%d:%s", line, val)
		if !seen[dedup] {
			seen[dedup] = true
			hits = append(hits, hit{line: line, cmd: val})
		}
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if isStringSliceType(node.Type) {
				for _, elt := range node.Elts {
					if lit, ok := elt.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						record(lit)
					}
				}
			}
		case *ast.CallExpr:
			if isNonCommandCall(node) {
				return true
			}
			for _, arg := range node.Args {
				if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					record(lit)
				}
			}
		}
		return true
	})

	if len(hits) == 0 {
		return
	}
	if _, allowed := allowlist[key]; allowed {
		res.matchedGitAllow[key] = true
		return
	}
	for _, h := range hits {
		res.violations = append(res.violations, violation{
			Rule: ruleGitPlumbingCLI,
			File: key.File,
			Line: h.line,
			Func: key.Func,
			Msg:  fmt.Sprintf("disallowed git plumbing CLI subcommand %q; use github.com/go-git/go-git/v5 in-process or add a reviewed entry to reviewedGitPlumbingAllowlist (local //Why: bypass is disabled)", h.cmd),
		})
	}
}

func isStringSliceType(expr ast.Expr) bool {
	arr, ok := expr.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	ident, ok := arr.Elt.(*ast.Ident)
	return ok && ident.Name == "string"
}

func isNonCommandCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	_, ignored := nonCommandCallPackages[pkgIdent.Name]
	return ignored
}

func checkOversizedByteStateMachineRule(
	fset *token.FileSet,
	fn *ast.FuncDecl,
	key allowKey,
	imports map[string]string,
	allowlist map[allowKey]string,
	res *scanResult,
) {
	startLine := fset.Position(fn.Body.Lbrace).Line
	endLine := fset.Position(fn.Body.Rbrace).Line
	lineSpan := endLine - startLine + 1
	if lineSpan < oversizedStateMachineMinLines {
		return
	}

	isWriterMethod := isIOWriterWriteMethod(fn)
	stats := inspectByteScanningStats(fn.Body)

	if isWriterMethod {
		if stats.forLoops == 0 && stats.numericIndexOps == 0 && stats.bytesIndexCalls == 0 {
			return
		}
	} else {
		//Why: Require explicit character/byte literal comparisons (>= 3) plus numeric indexing
		// and a loop to distinguish genuine byte-indexing state-machine parsers from normal
		// business logic that happens to loop over slices or maps.
		if !hasByteOrStringParam(fn) || stats.forLoops == 0 || stats.numericIndexOps == 0 || stats.charLiterals < 3 {
			return
		}
		if callsAnyVettedParser(fn.Body, imports) {
			return
		}
	}

	if _, allowed := allowlist[key]; allowed {
		res.matchedStateAllow[key] = true
		return
	}
	kind := "byte-indexing state machine"
	if isWriterMethod {
		kind = "io.Writer.Write byte state machine"
	}
	res.violations = append(res.violations, violation{
		Rule: ruleOversizedByteStateMachine,
		File: key.File,
		Line: startLine,
		Func: key.Func,
		Msg:  fmt.Sprintf("oversized hand-rolled %s (%d lines >= %d); replace with stdlib/vetted library or add a reviewed entry to reviewedByteStateMachineAllowlist (local //Why: bypass is disabled)", kind, lineSpan, oversizedStateMachineMinLines),
	})
}

func isIOWriterWriteMethod(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || len(fn.Recv.List) == 0 || fn.Name.Name != "Write" {
		return false
	}
	if fn.Type.Params == nil || len(fn.Type.Params.List) != 1 || !isByteSliceType(fn.Type.Params.List[0].Type) {
		return false
	}
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 2 {
		return false
	}
	r0, ok0 := fn.Type.Results.List[0].Type.(*ast.Ident)
	r1, ok1 := fn.Type.Results.List[1].Type.(*ast.Ident)
	return ok0 && ok1 && r0.Name == "int" && r1.Name == "error"
}

func isByteSliceType(expr ast.Expr) bool {
	arr, ok := expr.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	ident, ok := arr.Elt.(*ast.Ident)
	return ok && ident.Name == "byte"
}

func hasByteOrStringParam(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil {
		return false
	}
	for _, field := range fn.Type.Params.List {
		if isByteSliceType(field.Type) {
			return true
		}
		if ident, ok := field.Type.(*ast.Ident); ok && ident.Name == "string" {
			return true
		}
	}
	return false
}

type byteScanStats struct {
	forLoops        int
	numericIndexOps int
	charLiterals    int
	bytesIndexCalls int
	stringScanCalls int
}

func inspectByteScanningStats(body *ast.BlockStmt) byteScanStats {
	var s byteScanStats
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			s.forLoops++
		case *ast.IndexExpr:
			//Why: Ignore string-literal map key lookups (e.g. row["milestone"]) so JSON/map
			// field extractors are not mistaken for byte-indexing parsers.
			if lit, ok := node.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				return true
			}
			s.numericIndexOps++
		case *ast.BasicLit:
			if node.Kind == token.CHAR {
				s.charLiterals++
			}
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok {
					switch pkg.Name {
					case "bytes":
						if strings.HasPrefix(sel.Sel.Name, "Index") || strings.HasPrefix(sel.Sel.Name, "Split") || strings.HasPrefix(sel.Sel.Name, "Cut") {
							s.bytesIndexCalls++
						}
					case "strings":
						if strings.HasPrefix(sel.Sel.Name, "Index") || strings.HasPrefix(sel.Sel.Name, "Split") || strings.HasPrefix(sel.Sel.Name, "Cut") || strings.HasPrefix(sel.Sel.Name, "HasPrefix") {
							s.stringScanCalls++
						}
					}
				}
			}
		}
		return true
	})
	return s
}

func callsAnyVettedParser(body *ast.BlockStmt, imports map[string]string) bool {
	for _, spec := range standardFormatSpecs {
		if callsVettedImport(body, imports, spec.vettedImports) {
			return true
		}
	}
	return false
}

func callsVettedImport(body *ast.BlockStmt, imports map[string]string, vettedPaths []string) bool {
	activeAliases := make(map[string]bool)
	for impPath, alias := range imports {
		for _, vetted := range vettedPaths {
			if impPath == vetted || strings.HasPrefix(impPath, vetted+"/") {
				activeAliases[alias] = true
			}
		}
	}
	if len(activeAliases) == 0 {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if ident, ok := sel.X.(*ast.Ident); ok && activeAliases[ident.Name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func checkUnannotatedHandRolledRule(
	fset *token.FileSet,
	file *ast.File,
	fn *ast.FuncDecl,
	key allowKey,
	imports map[string]string,
	res *scanResult,
) {
	spec, matched := matchStandardFormatParserName(fn.Name.Name)
	if !matched || callsVettedImport(fn.Body, imports, spec.vettedImports) {
		return
	}
	stats := inspectByteScanningStats(fn.Body)
	hasManualParsing := stats.forLoops >= 1 && (stats.numericIndexOps > 0 || stats.charLiterals > 0 || stats.bytesIndexCalls > 0 || stats.stringScanCalls > 0)
	if !hasManualParsing || hasHandRolledWhyComment(fset, file, fn) {
		return
	}

	res.violations = append(res.violations, violation{
		Rule: ruleUnannotatedHandRolled,
		File: key.File,
		Line: fset.Position(fn.Pos()).Line,
		Func: key.Func,
		Msg:  fmt.Sprintf("possible hand-rolled %s parser without vetted library (%s) or explicit //Why: hand-rolled justification", spec.name, strings.Join(spec.vettedImports, ", ")),
	})
}

func matchStandardFormatParserName(name string) (formatSpec, bool) {
	lower := strings.ToLower(name)
	hasVerb := false
	for _, v := range parserVerbs {
		if strings.HasPrefix(lower, v) {
			hasVerb = true
			break
		}
	}
	if !hasVerb {
		return formatSpec{}, false
	}
	for _, spec := range standardFormatSpecs {
		for _, tok := range spec.nameTokens {
			if strings.Contains(lower, tok) {
				return spec, true
			}
		}
	}
	return formatSpec{}, false
}

func hasHandRolledWhyComment(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl) bool {
	if fn.Doc != nil {
		for _, c := range fn.Doc.List {
			if isHandRolledWhyText(c.Text) {
				return true
			}
		}
	}
	startLine := fset.Position(fn.Pos()).Line
	endLine := fset.Position(fn.End()).Line
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			line := fset.Position(c.Pos()).Line
			if line >= startLine-2 && line <= endLine && isHandRolledWhyText(c.Text) {
				return true
			}
		}
	}
	return false
}

func isHandRolledWhyText(commentText string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(commentText, "//"), "/*"))
	lower := strings.ToLower(trimmed)
	return strings.HasPrefix(lower, "why:") && strings.Contains(lower, "hand-rolled")
}

func repoRootDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for dir := wd; ; {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod from %s", wd)
		}
		dir = parent
	}
}

func TestRepoParserGuardrails(t *testing.T) {
	root := repoRootDir(t)
	opts := scanOptions{
		gitAllowlist:          reviewedGitPlumbingAllowlist,
		stateMachineAllowlist: reviewedByteStateMachineAllowlist,
	}

	var allViolations []violation
	matchedGit := make(map[allowKey]bool)
	matchedState := make(map[allowKey]bool)

	for _, subdir := range []string{"cmd", "internal"} {
		base := filepath.Join(root, subdir)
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
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			res, err := scanSource(filepath.ToSlash(rel), src, opts)
			if err != nil {
				return fmt.Errorf("parse %s: %w", rel, err)
			}
			allViolations = append(allViolations, res.violations...)
			for k := range res.matchedGitAllow {
				matchedGit[k] = true
			}
			for k := range res.matchedStateAllow {
				matchedState[k] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", subdir, err)
		}
	}

	if len(allViolations) > 0 {
		sort.Slice(allViolations, func(i, j int) bool {
			return allViolations[i].String() < allViolations[j].String()
		})
		var sb strings.Builder
		sb.WriteString("parser guardrail violations detected:\n")
		for _, v := range allViolations {
			sb.WriteString("  - ")
			sb.WriteString(v.String())
			sb.WriteByte('\n')
		}
		t.Fatal(sb.String())
	}

	for k := range reviewedGitPlumbingAllowlist {
		if !matchedGit[k] {
			t.Errorf("stale reviewedGitPlumbingAllowlist entry: %s (%s) — remove it now that the CLI call is gone", k.File, k.Func)
		}
	}
	for k := range reviewedByteStateMachineAllowlist {
		if !matchedState[k] {
			t.Errorf("stale reviewedByteStateMachineAllowlist entry: %s (%s) — remove it now that the state machine is gone", k.File, k.Func)
		}
	}
}

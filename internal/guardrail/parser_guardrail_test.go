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

// reviewedGitPlumbingAllowlist lists the only production scopes permitted to invoke
// banned git plumbing subcommands (cat-file, ls-tree, ls-files) via CLI. Local //Why:
// comments cannot bypass ruleGitPlumbingCLI; any new entry requires review approval here.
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
	parseFuncs    []string
}

var standardFormatSpecs = []formatSpec{
	{name: "JSON", nameTokens: []string{"json", "jsonc"}, vettedImports: []string{"encoding/json"}, parseFuncs: []string{"Unmarshal", "NewDecoder", "Valid"}},
	{name: "CSV", nameTokens: []string{"csv"}, vettedImports: []string{"encoding/csv"}, parseFuncs: []string{"NewReader"}},
	{name: "YAML", nameTokens: []string{"yaml", "yml"}, vettedImports: []string{"gopkg.in/yaml.v3", "gopkg.in/yaml.v2", "sigs.k8s.io/yaml", "github.com/goccy/go-yaml"}, parseFuncs: []string{"Unmarshal", "NewDecoder", "YAMLToJSON"}},
	{name: "UnifiedDiff", nameTokens: []string{"unifieddiff", "gitdiff", "diffhunk"}, vettedImports: []string{"github.com/bluekeyes/go-gitdiff/gitdiff"}, parseFuncs: []string{"Parse"}},
	{name: "Markdown", nameTokens: []string{"markdown", "frontmatter"}, vettedImports: []string{"github.com/yuin/goldmark"}, parseFuncs: []string{"New", "Convert", "Parser"}},
	{name: "Shell", nameTokens: []string{"shell", "dotenv"}, vettedImports: []string{"mvdan.cc/sh/v3/syntax", "github.com/google/shlex"}, parseFuncs: []string{"NewParser", "Split"}},
	{name: "JWT", nameTokens: []string{"jwt", "jws"}, vettedImports: []string{"github.com/golang-jwt/jwt"}, parseFuncs: []string{"Parse", "ParseWithClaims", "NewParser"}},
	{name: "GitConfig", nameTokens: []string{"gitconfig", "iniconfig"}, vettedImports: []string{"github.com/go-git/go-git/v5"}, parseFuncs: []string{"PlainOpen", "Open", "Config", "CommitObject", "TreeObject", "BlobObject"}},
	{name: "TOML", nameTokens: []string{"toml"}, vettedImports: []string{"github.com/BurntSushi/toml", "github.com/pelletier/go-toml"}, parseFuncs: []string{"Decode", "DecodeFile", "Unmarshal", "NewDecoder"}},
	{name: "XML", nameTokens: []string{"xml"}, vettedImports: []string{"encoding/xml"}, parseFuncs: []string{"Unmarshal", "NewDecoder"}},
	{name: "HTML", nameTokens: []string{"html"}, vettedImports: []string{"golang.org/x/net/html", "html/template"}, parseFuncs: []string{"Parse", "ParseFragment", "NewTokenizer"}},
}

var parserVerbs = []string{
	"parse", "scan", "probe", "lex", "tokenize", "decode", "unmarshal", "extract", "read",
}

// nonCommandCallImportPaths are stdlib formatting/string/error packages whose call arguments
// are diagnostic strings rather than subprocess argv invocations.
var nonCommandCallImportPaths = map[string]struct{}{
	"fmt": {}, "errors": {}, "log": {}, "log/slog": {}, "strings": {},
	"strconv": {}, "regexp": {}, "path": {}, "path/filepath": {},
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

	slashPath := filepath.ToSlash(relPath)
	imports := collectImportPaths(file)
	pkgStrings := collectPackageStringBindings(file)
	checkPackageDeclGitPlumbing(fset, file, slashPath, imports, pkgStrings, opts.gitAllowlist, &res)

	prevDeclEndLine := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			prevDeclEndLine = fset.Position(decl.End()).Line
			continue
		}
		key := allowKey{File: slashPath, Func: formatFuncName(fn)}
		checkGitPlumbingRule(fset, fn.Body, key, imports, pkgStrings, opts.gitAllowlist, &res)
		checkOversizedByteStateMachineRule(fset, fn, key, imports, opts.stateMachineAllowlist, &res)
		checkUnannotatedHandRolledRule(fset, file, fn, prevDeclEndLine, key, imports, &res)
		prevDeclEndLine = fset.Position(fn.End()).Line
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

func collectPackageStringBindings(file *ast.File) map[string]string {
	bindings := make(map[string]string)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if val, ok := evalStaticString(vs.Values[i], bindings, 0); ok {
						bindings[name.Name] = val
					}
				}
			}
		}
	}
	return bindings
}

func collectLocalStringBindings(body *ast.BlockStmt, base map[string]string) map[string]string {
	bindings := make(map[string]string, len(base)+8)
	for k, v := range base {
		bindings[k] = v
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.ValueSpec:
			for i, name := range stmt.Names {
				if i < len(stmt.Values) {
					if val, ok := evalStaticString(stmt.Values[i], bindings, 0); ok {
						bindings[name.Name] = val
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range stmt.Lhs {
				ident, ok := lhs.(*ast.Ident)
				if !ok || i >= len(stmt.Rhs) {
					continue
				}
				if val, ok := evalStaticString(stmt.Rhs[i], bindings, 0); ok {
					bindings[ident.Name] = val
				}
			}
		}
		return true
	})
	return bindings
}

// Why: Fold string literal concatenation (e.g. "ls-" + "files") and simple local/package
// const/var string bindings so banned git plumbing subcommands cannot evade detection
// via string splitting or variable indirection.
func evalStaticString(expr ast.Expr, bindings map[string]string, depth int) (string, bool) {
	if expr == nil || depth > 8 {
		return "", false
	}
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		val, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return val, true
	case *ast.ParenExpr:
		return evalStaticString(e.X, bindings, depth+1)
	case *ast.Ident:
		val, ok := bindings[e.Name]
		return val, ok
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, okL := evalStaticString(e.X, bindings, depth+1)
		right, okR := evalStaticString(e.Y, bindings, depth+1)
		if !okL || !okR {
			return "", false
		}
		return left + right, true
	default:
		return "", false
	}
}

func checkPackageDeclGitPlumbing(
	fset *token.FileSet,
	file *ast.File,
	slashPath string,
	imports map[string]string,
	pkgStrings map[string]string,
	allowlist map[allowKey]string,
	res *scanResult,
) {
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				key := allowKey{File: slashPath, Func: gd.Tok.String() + " " + name.Name}
				valExpr := vs.Values[i]
				if val, ok := evalStaticString(valExpr, pkgStrings, 0); ok {
					if _, banned := bannedGitPlumbingSubcommands[val]; banned {
						recordGitPlumbingHits(key, []gitPlumbingHit{{line: fset.Position(valExpr.Pos()).Line, cmd: val}}, allowlist, res)
						continue
					}
				}
				checkGitPlumbingRule(fset, valExpr, key, imports, pkgStrings, allowlist, res)
			}
		}
	}
}

type gitPlumbingHit struct {
	line int
	cmd  string
}

func checkGitPlumbingRule(
	fset *token.FileSet,
	root ast.Node,
	key allowKey,
	imports map[string]string,
	pkgStrings map[string]string,
	allowlist map[allowKey]string,
	res *scanResult,
) {
	bindings := pkgStrings
	if body, ok := root.(*ast.BlockStmt); ok {
		bindings = collectLocalStringBindings(body, pkgStrings)
	}
	nonCmdAliases := resolveNonCommandAliases(imports)

	var hits []gitPlumbingHit
	seen := make(map[string]bool)
	recordExpr := func(expr ast.Expr) {
		val, ok := evalStaticString(expr, bindings, 0)
		if !ok {
			return
		}
		if _, banned := bannedGitPlumbingSubcommands[val]; !banned {
			return
		}
		line := fset.Position(expr.Pos()).Line
		dedup := fmt.Sprintf("%d:%s", line, val)
		if !seen[dedup] {
			seen[dedup] = true
			hits = append(hits, gitPlumbingHit{line: line, cmd: val})
		}
	}

	ast.Inspect(root, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			for _, elt := range node.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					recordExpr(kv.Value)
				} else {
					recordExpr(elt)
				}
			}
		case *ast.CallExpr:
			if isNonCommandCall(node, nonCmdAliases) {
				return true
			}
			for _, arg := range node.Args {
				recordExpr(arg)
			}
		}
		return true
	})

	recordGitPlumbingHits(key, hits, allowlist, res)
}

func recordGitPlumbingHits(key allowKey, hits []gitPlumbingHit, allowlist map[allowKey]string, res *scanResult) {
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

func resolveNonCommandAliases(imports map[string]string) map[string]bool {
	aliases := make(map[string]bool)
	for impPath, alias := range imports {
		if _, ok := nonCommandCallImportPaths[impPath]; ok {
			aliases[alias] = true
		}
	}
	return aliases
}

func isNonCommandCall(call *ast.CallExpr, nonCmdAliases map[string]bool) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	return ok && nonCmdAliases[pkgIdent.Name]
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
	stats := inspectByteScanningStats(fn.Body, imports)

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

func inspectByteScanningStats(body *ast.BlockStmt, imports map[string]string) byteScanStats {
	bytesAlias := imports["bytes"]
	stringsAlias := imports["strings"]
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
					switch {
					case bytesAlias != "" && pkg.Name == bytesAlias:
						if strings.HasPrefix(sel.Sel.Name, "Index") || strings.HasPrefix(sel.Sel.Name, "Split") || strings.HasPrefix(sel.Sel.Name, "Cut") {
							s.bytesIndexCalls++
						}
					case stringsAlias != "" && pkg.Name == stringsAlias:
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
		if callsVettedParser(body, imports, spec) {
			return true
		}
	}
	return false
}

// Why: Match only known parse/decode entrypoints on vetted imports so calling an
// unrelated helper (e.g. json.Marshal for logging) cannot exempt a hand-rolled parser.
func callsVettedParser(body *ast.BlockStmt, imports map[string]string, spec formatSpec) bool {
	activeAliases := make(map[string]bool)
	for impPath, alias := range imports {
		for _, vetted := range spec.vettedImports {
			if impPath == vetted || strings.HasPrefix(impPath, vetted+"/") {
				activeAliases[alias] = true
			}
		}
	}
	if len(activeAliases) == 0 {
		return false
	}
	allowedFuncs := make(map[string]bool, len(spec.parseFuncs))
	for _, name := range spec.parseFuncs {
		allowedFuncs[name] = true
	}

	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if ident, ok := sel.X.(*ast.Ident); ok && activeAliases[ident.Name] && allowedFuncs[sel.Sel.Name] {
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
	prevDeclEndLine int,
	key allowKey,
	imports map[string]string,
	res *scanResult,
) {
	spec, matched := matchStandardFormatParserName(fn.Name.Name)
	if !matched || callsVettedParser(fn.Body, imports, spec) {
		return
	}
	stats := inspectByteScanningStats(fn.Body, imports)
	hasManualParsing := stats.forLoops >= 1 && (stats.numericIndexOps > 0 || stats.charLiterals > 0 || stats.bytesIndexCalls > 0 || stats.stringScanCalls > 0)
	if !hasManualParsing || hasHandRolledWhyComment(fset, file, fn, prevDeclEndLine) {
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

// Why: Accept //Why: hand-rolled only in the function's own doc comment, an immediately
// preceding detached comment strictly after the previous declaration's end line, or a
// leading body comment before the first statement — preventing comments from adjacent
// functions or deep nested closures from accidentally exempting a parser.
func hasHandRolledWhyComment(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, prevDeclEndLine int) bool {
	if fn.Doc != nil {
		for _, c := range fn.Doc.List {
			if isHandRolledWhyText(c.Text) {
				return true
			}
		}
	}
	fnLine := fset.Position(fn.Type.Func).Line
	bodyOpenLine := fset.Position(fn.Body.Lbrace).Line
	firstStmtLine := fset.Position(fn.Body.Rbrace).Line
	if len(fn.Body.List) > 0 {
		firstStmtLine = fset.Position(fn.Body.List[0].Pos()).Line
	}

	for _, cg := range file.Comments {
		cgStart := fset.Position(cg.Pos()).Line
		cgEnd := fset.Position(cg.End()).Line
		isPreceding := cgStart > prevDeclEndLine && cgEnd < fnLine && fnLine-cgEnd <= 2
		isLeadingBody := cgStart >= bodyOpenLine && cgEnd <= firstStmtLine
		if !isPreceding && !isLeadingBody {
			continue
		}
		for _, c := range cg.List {
			if isHandRolledWhyText(c.Text) {
				return true
			}
		}
	}
	return false
}

func isHandRolledWhyText(commentText string) bool {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(commentText, "//"), "/*")
	trimmed = strings.TrimSuffix(trimmed, "*/")
	for _, line := range strings.Split(trimmed, "\n") {
		lower := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*")))
		if strings.HasPrefix(lower, "why:") && strings.Contains(lower, "hand-rolled") {
			return true
		}
	}
	return false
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

	scanFile := func(path string) error {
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
	}

	rootEntries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("readdir root: %v", err)
	}
	for _, entry := range rootEntries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") && !strings.HasSuffix(entry.Name(), "_test.go") {
			if err := scanFile(filepath.Join(root, entry.Name())); err != nil {
				t.Fatalf("scan root file %s: %v", entry.Name(), err)
			}
		}
	}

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
			return scanFile(path)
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

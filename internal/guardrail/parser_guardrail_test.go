package guardrail

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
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

type gitPlumbingAllowEntry struct {
	subcommands []string
	reason      string
}

func (e gitPlumbingAllowEntry) allows(cmd string) bool {
	for _, s := range e.subcommands {
		if s == cmd {
			return true
		}
	}
	return false
}

type stateMachineAllowEntry struct {
	maxLines int
	reason   string
}

// reviewedGitPlumbingAllowlist lists the only production scopes permitted to invoke
// specific banned git plumbing subcommands (cat-file, ls-tree, ls-files) via CLI.
// Local //Why: comments cannot bypass ruleGitPlumbingCLI, and adding any subcommand
// outside an entry's subcommands list still fails.
var reviewedGitPlumbingAllowlist = map[allowKey]gitPlumbingAllowEntry{
	{File: "internal/subagent/review_shards.go", Func: "Engine.CollectReviewTargetFiles"}: {
		subcommands: []string{"ls-files"},
		reason:      "working-tree tracked/untracked file discovery via ls-files -z",
	},
	{File: "internal/subagent/review_git.go", Func: "Engine.collectFullRepoInventory"}: {
		subcommands: []string{"ls-files"},
		reason:      "tracked file inventory for full-repo review",
	},
	{File: "internal/task/git_commit_policy.go", Func: "evaluateGitCommitPolicyWithWarnings"}: {
		subcommands: []string{"ls-files"},
		reason:      "index pathspec inspection for commit policy gate",
	},
	{File: "internal/task/forge_workflow_gate.go", Func: "Manager.verifyCheckpointEvidence"}: {
		subcommands: []string{"ls-files"},
		reason:      "untracked file check for checkpoint evidence verification",
	},
}

// reviewedByteStateMachineAllowlist lists reviewed production functions permitted to
// exceed oversizedStateMachineMinLines while performing byte-level state-machine scanning.
// Local //Why: comments cannot bypass ruleOversizedByteStateMachine, and each entry pins
// a maxLines budget so an allowlisted function cannot silently grow new parsers.
var reviewedByteStateMachineAllowlist = map[allowKey]stateMachineAllowEntry{
	{File: "internal/preview/resp_guard.go", Func: "boundedRedisConn.observeReplyBytes"}: {
		maxLines: 95,
		reason:   "bounded RESP reply byte-cap guard on raw Redis TCP stream",
	},
	{File: "internal/runtime/devcontainer_env.go", Func: "expandLocalEnvInStringDepth"}: {
		maxLines: 75,
		reason:   "devcontainer ${localEnv:VAR:default} bounded placeholder expander",
	},
	{File: "internal/security/globpolicy.go", Func: "parseSegmentGlob"}: {
		maxLines: 70,
		reason:   "gitignore-style path segment glob compiler",
	},
	{File: "internal/subagent/driver.go", Func: "decodeJSONEscapeLayer"}: {
		maxLines: 95,
		reason:   "byte-offset-preserving JSON escape decoder for secret redaction",
	},
	{File: "internal/task/git_commit_msg.go", Func: "extractCommitMessage"}: {
		maxLines: 200,
		reason:   "git commit argv message extractor",
	},
	{File: "internal/workspace/patch_parse.go", Func: "normalizeHunkHeaderCounts"}: {
		maxLines: 160,
		reason:   "unified diff hunk-header count normalizer prior to go-gitdiff",
	},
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
	parseMethods  []string
}

var standardFormatSpecs = []formatSpec{
	//Why: Only direct parse/decode functions belong in parseFuncs; predicate helpers (e.g.
	// json.Valid) and constructors (e.g. NewDecoder/NewReader/NewParser) must not exempt a
	// function unless a consuming method in parseMethods is actually invoked on the value.
	{name: "JSON", nameTokens: []string{"json", "jsonc"}, vettedImports: []string{"encoding/json"}, parseFuncs: []string{"Unmarshal"}, parseMethods: []string{"Decode", "Token"}},
	{name: "CSV", nameTokens: []string{"csv"}, vettedImports: []string{"encoding/csv"}, parseMethods: []string{"Read", "ReadAll"}},
	{name: "YAML", nameTokens: []string{"yaml", "yml"}, vettedImports: []string{"gopkg.in/yaml.v3", "gopkg.in/yaml.v2", "sigs.k8s.io/yaml", "github.com/goccy/go-yaml"}, parseFuncs: []string{"Unmarshal", "YAMLToJSON"}, parseMethods: []string{"Decode"}},
	{name: "UnifiedDiff", nameTokens: []string{"unifieddiff", "gitdiff", "diffhunk"}, vettedImports: []string{"github.com/bluekeyes/go-gitdiff/gitdiff"}, parseFuncs: []string{"Parse"}},
	{name: "Markdown", nameTokens: []string{"markdown", "frontmatter"}, vettedImports: []string{"github.com/yuin/goldmark"}, parseFuncs: []string{"Convert"}, parseMethods: []string{"Parse", "Convert"}},
	{name: "Shell", nameTokens: []string{"shell", "dotenv"}, vettedImports: []string{"mvdan.cc/sh/v3/syntax", "github.com/google/shlex"}, parseFuncs: []string{"Split"}, parseMethods: []string{"Parse"}},
	{name: "JWT", nameTokens: []string{"jwt", "jws"}, vettedImports: []string{"github.com/golang-jwt/jwt"}, parseFuncs: []string{"Parse", "ParseWithClaims"}, parseMethods: []string{"Parse", "ParseWithClaims"}},
	{name: "GitConfig", nameTokens: []string{"gitconfig", "iniconfig"}, vettedImports: []string{"github.com/go-git/go-git/v5"}, parseMethods: []string{"Config", "CommitObject", "TreeObject", "BlobObject"}},
	{name: "TOML", nameTokens: []string{"toml"}, vettedImports: []string{"github.com/BurntSushi/toml", "github.com/pelletier/go-toml"}, parseFuncs: []string{"Decode", "DecodeFile", "Unmarshal"}, parseMethods: []string{"Decode"}},
	{name: "XML", nameTokens: []string{"xml"}, vettedImports: []string{"encoding/xml"}, parseFuncs: []string{"Unmarshal"}, parseMethods: []string{"Decode", "Token"}},
	{name: "HTML", nameTokens: []string{"html"}, vettedImports: []string{"golang.org/x/net/html", "html/template"}, parseFuncs: []string{"Parse", "ParseFragment"}, parseMethods: []string{"Next", "Token"}},
}

var parserVerbs = []string{
	"parse", "scan", "probe", "lex", "tokenize", "decode", "unmarshal", "extract", "read",
}

// diagnosticSinkCalls maps stdlib import paths to specific diagnostic/predicate functions
// whose arguments cannot construct subprocess argv (never blanket-suppressing string-building
// calls like fmt.Sprintf or strings.TrimSpace).
var diagnosticSinkCalls = map[string]map[string]bool{
	"fmt":      {"Errorf": true, "Print": true, "Printf": true, "Println": true, "Fprint": true, "Fprintf": true, "Fprintln": true},
	"errors":   {"New": true},
	"log":      {"Print": true, "Printf": true, "Println": true, "Fatal": true, "Fatalf": true, "Fatalln": true, "Panic": true, "Panicf": true, "Panicln": true},
	"log/slog": {"Debug": true, "Info": true, "Warn": true, "Error": true, "DebugContext": true, "InfoContext": true, "WarnContext": true, "ErrorContext": true},
	"strings":  {"Contains": true, "HasPrefix": true, "HasSuffix": true, "EqualFold": true, "Index": true, "LastIndex": true, "Count": true},
}

type scanOptions struct {
	gitAllowlist          map[allowKey]gitPlumbingAllowEntry
	stateMachineAllowlist map[allowKey]stateMachineAllowEntry
}

type scanResult struct {
	violations        []violation
	matchedGitAllow   map[allowKey]bool
	matchedStateAllow map[allowKey]bool
}

type funcTarget struct {
	name            string
	funcType        *ast.FuncType
	body            *ast.BlockStmt
	doc             *ast.CommentGroup
	startPos        token.Pos
	prevDeclEndLine int
	isWriterMethod  bool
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
	checkPackageDecls(fset, file, slashPath, imports, pkgStrings, opts, &res)

	prevDeclEndLine := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			prevDeclEndLine = fset.Position(decl.End()).Line
			continue
		}
		funcName := formatFuncName(fn)
		key := allowKey{File: slashPath, Func: funcName}
		checkGitPlumbingRule(fset, fn, key, imports, pkgStrings, opts.gitAllowlist, &res)

		target := funcTarget{
			name:            fn.Name.Name,
			funcType:        fn.Type,
			body:            fn.Body,
			doc:             fn.Doc,
			startPos:        fn.Type.Func,
			prevDeclEndLine: prevDeclEndLine,
			isWriterMethod:  isIOWriterWriteMethod(fn),
		}
		checkOversizedByteStateMachineFunc(fset, target, key, imports, opts.stateMachineAllowlist, &res)
		checkUnannotatedHandRolledFunc(fset, file, target, key, imports, &res)
		checkNestedFuncLitsInBlock(fset, file, fn.Body, slashPath, funcName, imports, opts, &res)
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

// stringEnv tracks the conservative set of static string values an identifier may hold
// at the current program point (supporting branch/loop mutation propagation).
type stringEnv map[string][]string

func cloneStringEnv(src stringEnv) stringEnv {
	dst := make(stringEnv, len(src)+4)
	for k, vals := range src {
		if vals == nil {
			dst[k] = nil
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[k] = cp
	}
	return dst
}

func mergeStringSet(existing, added []string) []string {
	if len(added) == 0 {
		return existing
	}
	seen := make(map[string]bool, len(existing)+len(added))
	out := make([]string, 0, len(existing)+len(added))
	for _, v := range existing {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range added {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func collectPackageStringBindings(file *ast.File) stringEnv {
	bindings := make(stringEnv)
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
					if vals := evalStaticStrings(vs.Values[i], bindings, 0); len(vals) > 0 {
						bindings[name.Name] = vals
					}
				}
			}
		}
	}
	return bindings
}

// Why: Fold string literal concatenation (e.g. "ls-" + "files"), simple string-normalizing
// calls (strings.TrimSpace, fmt.Sprintf with literal), and conservatively expand possible
// string values across branch/loop assignments so banned git plumbing subcommands cannot
// evade detection via string splitting, formatting wrappers, or conditional mutation.
func evalStaticStrings(expr ast.Expr, bindings stringEnv, depth int) []string {
	if expr == nil || depth > 8 {
		return nil
	}
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return nil
		}
		val, err := strconv.Unquote(e.Value)
		if err != nil {
			return nil
		}
		return []string{val}
	case *ast.ParenExpr:
		return evalStaticStrings(e.X, bindings, depth+1)
	case *ast.Ident:
		return bindings[e.Name]
	case *ast.SelectorExpr:
		if key := selectorEnvKey(e); key != "" {
			return bindings[key]
		}
		return nil
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return nil
		}
		lefts := evalStaticStrings(e.X, bindings, depth+1)
		rights := evalStaticStrings(e.Y, bindings, depth+1)
		if len(lefts) == 0 || len(rights) == 0 {
			return nil
		}
		var out []string
		for _, l := range lefts {
			for _, r := range rights {
				if len(out) >= 16 {
					return out
				}
				out = mergeStringSet(out, []string{l + r})
			}
		}
		return out
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "TrimSpace":
				if len(e.Args) == 1 {
					vals := evalStaticStrings(e.Args[0], bindings, depth+1)
					out := make([]string, 0, len(vals))
					for _, v := range vals {
						out = mergeStringSet(out, []string{strings.TrimSpace(v)})
					}
					return out
				}
			case "ToLower":
				if len(e.Args) == 1 {
					vals := evalStaticStrings(e.Args[0], bindings, depth+1)
					out := make([]string, 0, len(vals))
					for _, v := range vals {
						out = mergeStringSet(out, []string{strings.ToLower(v)})
					}
					return out
				}
			case "Sprintf":
				return evalStaticSprintf(e.Args, bindings, depth)
			}
		}
		return nil
	default:
		return nil
	}
}

func selectorEnvKey(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		base := selectorEnvKey(e.X)
		if base == "" {
			return ""
		}
		return base + "." + e.Sel.Name
	default:
		return ""
	}
}

//Why: Evaluate static fmt.Sprintf calls with %s/%q/%v/%% verbs so formatting wrappers
// like fmt.Sprintf("%s-%s", "cat", "file") cannot bypass Rule 1 git plumbing detection.
func evalStaticSprintf(args []ast.Expr, bindings stringEnv, depth int) []string {
	if len(args) == 0 {
		return nil
	}
	fmts := evalStaticStrings(args[0], bindings, depth+1)
	if len(fmts) == 0 {
		return nil
	}
	if len(args) == 1 {
		out := make([]string, 0, len(fmts))
		for _, f := range fmts {
			out = mergeStringSet(out, []string{strings.ReplaceAll(f, "%%", "%")})
		}
		return out
	}
	argSets := make([][]string, len(args)-1)
	for i, arg := range args[1:] {
		vals := evalStaticStrings(arg, bindings, depth+1)
		if len(vals) == 0 {
			return nil
		}
		argSets[i] = vals
	}
	combos := expandStringProduct(argSets, 16)
	var out []string
	for _, f := range fmts {
		for _, combo := range combos {
			if len(out) >= 16 {
				return out
			}
			if formatted, ok := formatStaticSprintf(f, combo); ok {
				out = mergeStringSet(out, []string{formatted})
			}
		}
	}
	return out
}

func formatStaticSprintf(format string, args []string) (string, bool) {
	var sb strings.Builder
	argIdx := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			sb.WriteByte(format[i])
			continue
		}
		if i+1 >= len(format) {
			return "", false
		}
		i++
		switch format[i] {
		case '%':
			sb.WriteByte('%')
		case 's', 'v':
			if argIdx >= len(args) {
				return "", false
			}
			sb.WriteString(args[argIdx])
			argIdx++
		case 'q':
			if argIdx >= len(args) {
				return "", false
			}
			sb.WriteString(strconv.Quote(args[argIdx]))
			argIdx++
		default:
			return "", false
		}
	}
	if argIdx != len(args) {
		return "", false
	}
	return sb.String(), true
}

func expandStringProduct(sets [][]string, limit int) [][]string {
	acc := [][]string{{}}
	for _, set := range sets {
		var next [][]string
		for _, prefix := range acc {
			for _, item := range set {
				if len(next) >= limit {
					return next
				}
				row := make([]string, len(prefix)+1)
				copy(row, prefix)
				row[len(prefix)] = item
				next = append(next, row)
			}
		}
		acc = next
	}
	return acc
}

func checkPackageDecls(
	fset *token.FileSet,
	file *ast.File,
	slashPath string,
	imports map[string]string,
	pkgStrings stringEnv,
	opts scanOptions,
	res *scanResult,
) {
	prevEndLine := 0
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			prevEndLine = fset.Position(decl.End()).Line
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			doc := vs.Doc
			if doc == nil {
				doc = gd.Doc
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				key := allowKey{File: slashPath, Func: gd.Tok.String() + " " + name.Name}
				valExpr := vs.Values[i]
				if vals := evalStaticStrings(valExpr, pkgStrings, 0); len(vals) > 0 {
					var directHits []gitPlumbingHit
					for _, val := range vals {
						if _, banned := bannedGitPlumbingSubcommands[val]; banned {
							directHits = append(directHits, gitPlumbingHit{line: fset.Position(valExpr.Pos()).Line, cmd: val})
						}
					}
					if len(directHits) > 0 {
						recordGitPlumbingHits(key, directHits, opts.gitAllowlist, res)
						continue
					}
				}
				checkGitPlumbingRule(fset, valExpr, key, imports, pkgStrings, opts.gitAllowlist, res)
				//Why: Inspect every FuncLit anywhere inside package-level initializers (including
				// map/struct/slice composite literals and call arguments), not only direct RHS FuncLits.
				checkFuncLitsInExpr(fset, file, valExpr, slashPath, key.Func, name.Name, doc, gd.Pos(), prevEndLine, imports, opts, res)
			}
		}
		prevEndLine = fset.Position(gd.End()).Line
	}
}

func checkFuncLitsInExpr(
	fset *token.FileSet,
	file *ast.File,
	expr ast.Expr,
	slashPath string,
	outerScope string,
	enclosingName string,
	doc *ast.CommentGroup,
	declStartPos token.Pos,
	prevEndLine int,
	imports map[string]string,
	opts scanOptions,
	res *scanResult,
) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.FuncLit:
		if e.Body == nil {
			return
		}
		line := fset.Position(e.Pos()).Line
		keyFunc := outerScope
		if enclosingName != "" && !strings.HasSuffix(outerScope, enclosingName) {
			keyFunc = outerScope + "." + enclosingName
		} else if enclosingName == "" {
			keyFunc = fmt.Sprintf("%s.funcLit@L%d", outerScope, line)
		}
		startPos := declStartPos
		if !startPos.IsValid() {
			startPos = e.Pos()
		}
		key := allowKey{File: slashPath, Func: keyFunc}
		target := funcTarget{
			name:            enclosingName,
			funcType:        e.Type,
			body:            e.Body,
			doc:             doc,
			startPos:        startPos,
			prevDeclEndLine: prevEndLine,
		}
		checkOversizedByteStateMachineFunc(fset, target, key, imports, opts.stateMachineAllowlist, res)
		if enclosingName != "" {
			checkUnannotatedHandRolledFunc(fset, file, target, key, imports, res)
		}
		checkNestedFuncLitsInBlock(fset, file, e.Body, slashPath, keyFunc, imports, opts, res)
	case *ast.CompositeLit:
		eltPrevEndLine := fset.Position(e.Lbrace).Line
		for _, elt := range e.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				keyHint := compositeKeyHint(kv.Key)
				combined := combineNameHint(enclosingName, keyHint)
				checkFuncLitsInExpr(fset, file, kv.Value, slashPath, outerScope, combined, nil, kv.Pos(), eltPrevEndLine, imports, opts, res)
			} else {
				checkFuncLitsInExpr(fset, file, elt, slashPath, outerScope, enclosingName, nil, elt.Pos(), eltPrevEndLine, imports, opts, res)
			}
			eltPrevEndLine = fset.Position(elt.End()).Line
		}
	case *ast.CallExpr:
		checkFuncLitsInExpr(fset, file, e.Fun, slashPath, outerScope, enclosingName, nil, token.NoPos, prevEndLine, imports, opts, res)
		argPrevEndLine := fset.Position(e.Lparen).Line
		for _, arg := range e.Args {
			checkFuncLitsInExpr(fset, file, arg, slashPath, outerScope, enclosingName, nil, arg.Pos(), argPrevEndLine, imports, opts, res)
			argPrevEndLine = fset.Position(arg.End()).Line
		}
	case *ast.ParenExpr:
		checkFuncLitsInExpr(fset, file, e.X, slashPath, outerScope, enclosingName, doc, declStartPos, prevEndLine, imports, opts, res)
	case *ast.UnaryExpr:
		checkFuncLitsInExpr(fset, file, e.X, slashPath, outerScope, enclosingName, doc, declStartPos, prevEndLine, imports, opts, res)
	case *ast.BinaryExpr:
		checkFuncLitsInExpr(fset, file, e.X, slashPath, outerScope, enclosingName, nil, token.NoPos, prevEndLine, imports, opts, res)
		checkFuncLitsInExpr(fset, file, e.Y, slashPath, outerScope, enclosingName, nil, token.NoPos, prevEndLine, imports, opts, res)
	case *ast.SelectorExpr:
		checkFuncLitsInExpr(fset, file, e.X, slashPath, outerScope, enclosingName, nil, token.NoPos, prevEndLine, imports, opts, res)
	case *ast.IndexExpr:
		checkFuncLitsInExpr(fset, file, e.X, slashPath, outerScope, enclosingName, nil, token.NoPos, prevEndLine, imports, opts, res)
		checkFuncLitsInExpr(fset, file, e.Index, slashPath, outerScope, enclosingName, nil, token.NoPos, prevEndLine, imports, opts, res)
	case *ast.TypeAssertExpr:
		checkFuncLitsInExpr(fset, file, e.X, slashPath, outerScope, enclosingName, nil, token.NoPos, prevEndLine, imports, opts, res)
	}
}

func compositeKeyHint(key ast.Expr) string {
	switch k := key.(type) {
	case *ast.Ident:
		return k.Name
	case *ast.BasicLit:
		if k.Kind == token.STRING {
			if v, err := strconv.Unquote(k.Value); err == nil {
				return v
			}
		}
	}
	return ""
}

func combineNameHint(base, suffix string) string {
	if base == "" {
		return suffix
	}
	if suffix == "" {
		return base
	}
	return base + "_" + suffix
}

func assignTargetNameHint(lhs ast.Expr) string {
	switch target := lhs.(type) {
	case *ast.Ident:
		return target.Name
	case *ast.SelectorExpr:
		return combineNameHint(assignTargetNameHint(target.X), target.Sel.Name)
	case *ast.IndexExpr:
		return combineNameHint(assignTargetNameHint(target.X), compositeKeyHint(target.Index))
	default:
		return ""
	}
}

// Why: Walk every Go statement form recursively (including else-if chains, type switches,
// select/comm clauses, and control-flow headers) while tracking prevEndLine so local
// parser closures neither escape detection nor lose //Why: hand-rolled comment attribution.
func checkNestedFuncLitsInBlock(
	fset *token.FileSet,
	file *ast.File,
	body *ast.BlockStmt,
	slashPath string,
	outerName string,
	imports map[string]string,
	opts scanOptions,
	res *scanResult,
) {
	if body == nil {
		return
	}
	prevEndLine := fset.Position(body.Lbrace).Line
	for _, stmt := range body.List {
		checkNestedFuncLitsInStmt(fset, file, stmt, prevEndLine, slashPath, outerName, imports, opts, res)
		prevEndLine = fset.Position(stmt.End()).Line
	}
}

func checkNestedFuncLitsInStmt(
	fset *token.FileSet,
	file *ast.File,
	stmt ast.Stmt,
	prevEndLine int,
	slashPath string,
	outerName string,
	imports map[string]string,
	opts scanOptions,
	res *scanResult,
) {
	if stmt == nil {
		return
	}
	switch st := stmt.(type) {
	case *ast.AssignStmt:
		for i, rhs := range st.Rhs {
			nameHint := ""
			if i < len(st.Lhs) {
				nameHint = assignTargetNameHint(st.Lhs[i])
			}
			checkFuncLitsInExpr(fset, file, rhs, slashPath, outerName, nameHint, nil, st.Pos(), prevEndLine, imports, opts, res)
		}
	case *ast.DeclStmt:
		if gd, ok := st.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for i, val := range vs.Values {
						nameHint := ""
						if i < len(vs.Names) {
							nameHint = vs.Names[i].Name
						}
						checkFuncLitsInExpr(fset, file, val, slashPath, outerName, nameHint, vs.Doc, st.Pos(), prevEndLine, imports, opts, res)
					}
				}
			}
		}
	case *ast.ExprStmt:
		checkFuncLitsInExpr(fset, file, st.X, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
	case *ast.ReturnStmt:
		for _, r := range st.Results {
			checkFuncLitsInExpr(fset, file, r, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
		}
	case *ast.GoStmt:
		checkFuncLitsInExpr(fset, file, st.Call, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
	case *ast.DeferStmt:
		checkFuncLitsInExpr(fset, file, st.Call, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
	case *ast.SendStmt:
		checkFuncLitsInExpr(fset, file, st.Chan, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
		checkFuncLitsInExpr(fset, file, st.Value, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
	case *ast.BlockStmt:
		checkNestedFuncLitsInBlock(fset, file, st, slashPath, outerName, imports, opts, res)
	case *ast.IfStmt:
		checkNestedFuncLitsInStmt(fset, file, st.Init, prevEndLine, slashPath, outerName, imports, opts, res)
		checkFuncLitsInExpr(fset, file, st.Cond, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
		checkNestedFuncLitsInBlock(fset, file, st.Body, slashPath, outerName, imports, opts, res)
		checkNestedFuncLitsInStmt(fset, file, st.Else, fset.Position(st.Body.End()).Line, slashPath, outerName, imports, opts, res)
	case *ast.ForStmt:
		checkNestedFuncLitsInStmt(fset, file, st.Init, prevEndLine, slashPath, outerName, imports, opts, res)
		checkFuncLitsInExpr(fset, file, st.Cond, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
		checkNestedFuncLitsInStmt(fset, file, st.Post, prevEndLine, slashPath, outerName, imports, opts, res)
		checkNestedFuncLitsInBlock(fset, file, st.Body, slashPath, outerName, imports, opts, res)
	case *ast.RangeStmt:
		checkFuncLitsInExpr(fset, file, st.X, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
		checkNestedFuncLitsInBlock(fset, file, st.Body, slashPath, outerName, imports, opts, res)
	case *ast.SwitchStmt:
		checkNestedFuncLitsInStmt(fset, file, st.Init, prevEndLine, slashPath, outerName, imports, opts, res)
		checkFuncLitsInExpr(fset, file, st.Tag, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
		checkNestedFuncLitsInBlock(fset, file, st.Body, slashPath, outerName, imports, opts, res)
	case *ast.TypeSwitchStmt:
		checkNestedFuncLitsInStmt(fset, file, st.Init, prevEndLine, slashPath, outerName, imports, opts, res)
		checkNestedFuncLitsInStmt(fset, file, st.Assign, prevEndLine, slashPath, outerName, imports, opts, res)
		checkNestedFuncLitsInBlock(fset, file, st.Body, slashPath, outerName, imports, opts, res)
	case *ast.SelectStmt:
		checkNestedFuncLitsInBlock(fset, file, st.Body, slashPath, outerName, imports, opts, res)
	case *ast.CaseClause:
		for _, expr := range st.List {
			checkFuncLitsInExpr(fset, file, expr, slashPath, outerName, "", nil, st.Pos(), prevEndLine, imports, opts, res)
		}
		checkNestedFuncLitsInBlock(fset, file, &ast.BlockStmt{Lbrace: st.Colon, List: st.Body}, slashPath, outerName, imports, opts, res)
	case *ast.CommClause:
		checkNestedFuncLitsInStmt(fset, file, st.Comm, prevEndLine, slashPath, outerName, imports, opts, res)
		checkNestedFuncLitsInBlock(fset, file, &ast.BlockStmt{Lbrace: st.Colon, List: st.Body}, slashPath, outerName, imports, opts, res)
	case *ast.LabeledStmt:
		checkNestedFuncLitsInStmt(fset, file, st.Stmt, prevEndLine, slashPath, outerName, imports, opts, res)
	}
}

type gitPlumbingHit struct {
	line int
	cmd  string
}

type gitPlumbingScanner struct {
	fset            *token.FileSet
	diagnosticSinks map[string]map[string]bool
	hits            []gitPlumbingHit
	seen            map[string]bool
}

func (s *gitPlumbingScanner) checkExprValue(expr ast.Expr, env stringEnv) {
	vals := evalStaticStrings(expr, env, 0)
	for _, val := range vals {
		if _, banned := bannedGitPlumbingSubcommands[val]; !banned {
			continue
		}
		line := s.fset.Position(expr.Pos()).Line
		dedup := fmt.Sprintf("%d:%s", line, val)
		if !s.seen[dedup] {
			s.seen[dedup] = true
			s.hits = append(s.hits, gitPlumbingHit{line: line, cmd: val})
		}
	}
}

// Why: Propagate every binding mutated in a child block/branch that was NOT newly
// declared inside that child scope — even if the outer variable was a function parameter
// or initialized from a non-static call (so it had no prior key in parent).
func propagateOuterMutations(parent, child stringEnv, declaredInChild map[string]bool) {
	for k, vals := range child {
		root, _, _ := strings.Cut(k, ".")
		if declaredInChild[k] || declaredInChild[root] || len(vals) == 0 {
			continue
		}
		parent[k] = mergeStringSet(parent[k], vals)
	}
}

// Why: Walk statements and expressions in lexical source order with block-scoped string
// value sets, propagating outer-variable mutations out of conditionals/loops/blocks while
// isolating newly declared bindings and closure scopes.
func (s *gitPlumbingScanner) walkStmt(stmt ast.Stmt, env stringEnv, declared map[string]bool) {
	if stmt == nil {
		return
	}
	switch st := stmt.(type) {
	case *ast.BlockStmt:
		child := cloneStringEnv(env)
		childDecl := make(map[string]bool)
		for _, sub := range st.List {
			s.walkStmt(sub, child, childDecl)
		}
		propagateOuterMutations(env, child, childDecl)
	case *ast.DeclStmt:
		if gd, ok := st.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for i, name := range vs.Names {
						declared[name.Name] = true
						if i < len(vs.Values) {
							s.walkExpr(vs.Values[i], env)
							if vals := evalStaticStrings(vs.Values[i], env, 0); len(vals) > 0 {
								env[name.Name] = vals
							} else {
								env[name.Name] = nil
							}
						} else {
							env[name.Name] = nil
						}
					}
				}
			}
		}
	case *ast.AssignStmt:
		//Why: Evaluate all RHS expressions against pre-assignment env before mutating
		// any LHS binding, matching Go's parallel assignment evaluation semantics.
		rhsValSets := make([][]string, len(st.Rhs))
		for i, rhs := range st.Rhs {
			s.walkExpr(rhs, env)
			rhsValSets[i] = evalStaticStrings(rhs, env, 0)
		}
		applyBinding := func(key string, rhsVals []string) {
			if st.Tok == token.ADD_ASSIGN {
				prevVals := env[key]
				if len(prevVals) > 0 && len(rhsVals) > 0 {
					var combined []string
					for _, p := range prevVals {
						for _, r := range rhsVals {
							combined = mergeStringSet(combined, []string{p + r})
						}
					}
					env[key] = combined
				} else {
					env[key] = nil
				}
			} else if len(rhsVals) > 0 {
				env[key] = rhsVals
			} else {
				env[key] = nil
			}
		}
		//Why: Multi-return calls (e.g. err, sub := pair()) have len(Rhs)==1 < len(Lhs);
		// iterate every LHS so all := targets are marked declared and cleared in env.
		multiReturn := len(st.Rhs) == 1 && len(st.Lhs) > 1
		for i, lhs := range st.Lhs {
			var rhs ast.Expr
			var rhsVals []string
			if !multiReturn && i < len(st.Rhs) {
				rhs = st.Rhs[i]
				rhsVals = rhsValSets[i]
			}
			switch target := lhs.(type) {
			case *ast.Ident:
				if target.Name == "_" {
					continue
				}
				if st.Tok == token.DEFINE {
					declared[target.Name] = true
				}
				applyBinding(target.Name, rhsVals)
			case *ast.SelectorExpr:
				if key := selectorEnvKey(target); key != "" {
					applyBinding(key, rhsVals)
				} else if rhs != nil {
					s.checkExprValue(rhs, env)
				}
			case *ast.IndexExpr:
				if rhs != nil {
					s.checkExprValue(rhs, env)
				}
			}
		}
	case *ast.ExprStmt:
		s.walkExpr(st.X, env)
	case *ast.ReturnStmt:
		for _, r := range st.Results {
			s.walkExpr(r, env)
		}
	case *ast.GoStmt:
		s.walkExpr(st.Call, env)
	case *ast.DeferStmt:
		s.walkExpr(st.Call, env)
	case *ast.SendStmt:
		s.walkExpr(st.Chan, env)
		s.walkExpr(st.Value, env)
	case *ast.IfStmt:
		//Why: Go's if-init scope covers both then and else branches; cloning elseEnv and
		// elseDecl from post-Init state preserves Init mutations to outer vars while
		// keeping Init-declared locals from leaking into the enclosing scope.
		initEnv := cloneStringEnv(env)
		initDecl := make(map[string]bool)
		s.walkStmt(st.Init, initEnv, initDecl)
		s.walkExpr(st.Cond, initEnv)
		thenEnv := cloneStringEnv(initEnv)
		thenDecl := maps.Clone(initDecl)
		s.walkStmt(st.Body, thenEnv, thenDecl)
		propagateOuterMutations(env, thenEnv, thenDecl)
		if st.Else != nil {
			elseEnv := cloneStringEnv(initEnv)
			elseDecl := maps.Clone(initDecl)
			s.walkStmt(st.Else, elseEnv, elseDecl)
			propagateOuterMutations(env, elseEnv, elseDecl)
		} else {
			propagateOuterMutations(env, initEnv, initDecl)
		}
	case *ast.ForStmt:
		child := cloneStringEnv(env)
		childDecl := make(map[string]bool)
		s.walkStmt(st.Init, child, childDecl)
		s.walkExpr(st.Cond, child)
		s.walkStmt(st.Body, child, childDecl)
		s.walkStmt(st.Post, child, childDecl)
		propagateOuterMutations(env, child, childDecl)
	case *ast.RangeStmt:
		child := cloneStringEnv(env)
		childDecl := make(map[string]bool)
		s.walkExpr(st.X, child)
		if st.Tok == token.DEFINE {
			if ident, ok := st.Key.(*ast.Ident); ok && ident.Name != "_" {
				childDecl[ident.Name] = true
				delete(child, ident.Name)
			}
			if ident, ok := st.Value.(*ast.Ident); ok && ident.Name != "_" {
				childDecl[ident.Name] = true
				delete(child, ident.Name)
			}
		}
		s.walkStmt(st.Body, child, childDecl)
		propagateOuterMutations(env, child, childDecl)
	case *ast.SwitchStmt:
		child := cloneStringEnv(env)
		childDecl := make(map[string]bool)
		s.walkStmt(st.Init, child, childDecl)
		s.walkExpr(st.Tag, child)
		s.walkStmt(st.Body, child, childDecl)
		propagateOuterMutations(env, child, childDecl)
	case *ast.TypeSwitchStmt:
		child := cloneStringEnv(env)
		childDecl := make(map[string]bool)
		s.walkStmt(st.Init, child, childDecl)
		s.walkStmt(st.Assign, child, childDecl)
		s.walkStmt(st.Body, child, childDecl)
		propagateOuterMutations(env, child, childDecl)
	case *ast.CaseClause:
		// Skip st.List so switch allowlists like `case "ls-files":` are not flagged.
		child := cloneStringEnv(env)
		childDecl := make(map[string]bool)
		for _, sub := range st.Body {
			s.walkStmt(sub, child, childDecl)
		}
		propagateOuterMutations(env, child, childDecl)
	case *ast.SelectStmt:
		s.walkStmt(st.Body, env, declared)
	case *ast.CommClause:
		child := cloneStringEnv(env)
		childDecl := make(map[string]bool)
		s.walkStmt(st.Comm, child, childDecl)
		for _, sub := range st.Body {
			s.walkStmt(sub, child, childDecl)
		}
		propagateOuterMutations(env, child, childDecl)
	case *ast.LabeledStmt:
		s.walkStmt(st.Stmt, env, declared)
	}
}

func (s *gitPlumbingScanner) walkExpr(expr ast.Expr, env stringEnv) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				s.checkExprValue(kv.Value, env)
				s.walkExpr(kv.Key, env)
				s.walkExpr(kv.Value, env)
			} else {
				s.checkExprValue(elt, env)
				s.walkExpr(elt, env)
			}
		}
	case *ast.CallExpr:
		s.walkExpr(e.Fun, env)
		checkArgs := !isDiagnosticSinkCall(e, s.diagnosticSinks)
		for _, arg := range e.Args {
			if checkArgs {
				s.checkExprValue(arg, env)
			}
			s.walkExpr(arg, env)
		}
	case *ast.FuncLit:
		// Isolate closure scope so inner assignments cannot bleed into outer sequential calls,
		// and clear closure parameter/result names that shadow outer bindings.
		closureEnv := cloneStringEnv(env)
		clearFuncTypeFromEnv(closureEnv, e.Type)
		s.walkStmt(e.Body, closureEnv, make(map[string]bool))
	case *ast.UnaryExpr:
		s.walkExpr(e.X, env)
	case *ast.BinaryExpr:
		s.walkExpr(e.X, env)
		s.walkExpr(e.Y, env)
	case *ast.ParenExpr:
		s.walkExpr(e.X, env)
	case *ast.SelectorExpr:
		s.walkExpr(e.X, env)
	case *ast.IndexExpr:
		s.walkExpr(e.X, env)
		s.walkExpr(e.Index, env)
	case *ast.SliceExpr:
		s.walkExpr(e.X, env)
		s.walkExpr(e.Low, env)
		s.walkExpr(e.High, env)
		s.walkExpr(e.Max, env)
	case *ast.TypeAssertExpr:
		s.walkExpr(e.X, env)
	case *ast.StarExpr:
		s.walkExpr(e.X, env)
	}
}

func checkGitPlumbingRule(
	fset *token.FileSet,
	root ast.Node,
	key allowKey,
	imports map[string]string,
	pkgStrings stringEnv,
	allowlist map[allowKey]gitPlumbingAllowEntry,
	res *scanResult,
) {
	scanner := &gitPlumbingScanner{
		fset:            fset,
		diagnosticSinks: resolveDiagnosticSinks(imports),
		seen:            make(map[string]bool),
	}
	env := cloneStringEnv(pkgStrings)
	switch node := root.(type) {
	case *ast.FuncDecl:
		clearFieldListFromEnv(env, node.Recv)
		clearFuncTypeFromEnv(env, node.Type)
		scanner.walkStmt(node.Body, env, make(map[string]bool))
	case ast.Stmt:
		scanner.walkStmt(node, env, make(map[string]bool))
	case ast.Expr:
		scanner.walkExpr(node, env)
	}
	recordGitPlumbingHits(key, scanner.hits, allowlist, res)
}

func clearFuncTypeFromEnv(env stringEnv, ft *ast.FuncType) {
	if ft == nil {
		return
	}
	clearFieldListFromEnv(env, ft.Params)
	clearFieldListFromEnv(env, ft.Results)
}

func clearFieldListFromEnv(env stringEnv, fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		for _, name := range field.Names {
			if name.Name == "_" {
				continue
			}
			delete(env, name.Name)
			prefix := name.Name + "."
			for k := range env {
				if strings.HasPrefix(k, prefix) {
					delete(env, k)
				}
			}
		}
	}
}

func recordGitPlumbingHits(key allowKey, hits []gitPlumbingHit, allowlist map[allowKey]gitPlumbingAllowEntry, res *scanResult) {
	if len(hits) == 0 {
		return
	}
	entry, hasEntry := allowlist[key]
	for _, h := range hits {
		if hasEntry && entry.allows(h.cmd) {
			res.matchedGitAllow[key] = true
			continue
		}
		res.violations = append(res.violations, violation{
			Rule: ruleGitPlumbingCLI,
			File: key.File,
			Line: h.line,
			Func: key.Func,
			Msg:  fmt.Sprintf("disallowed git plumbing CLI subcommand %q; use github.com/go-git/go-git/v5 in-process or add a reviewed entry to reviewedGitPlumbingAllowlist (local //Why: bypass is disabled)", h.cmd),
		})
	}
}

func resolveDiagnosticSinks(imports map[string]string) map[string]map[string]bool {
	sinks := make(map[string]map[string]bool)
	for impPath, alias := range imports {
		if funcs, ok := diagnosticSinkCalls[impPath]; ok {
			sinks[alias] = funcs
		}
	}
	return sinks
}

func isDiagnosticSinkCall(call *ast.CallExpr, sinks map[string]map[string]bool) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	funcs, ok := sinks[pkgIdent.Name]
	return ok && funcs[sel.Sel.Name]
}

func checkOversizedByteStateMachineFunc(
	fset *token.FileSet,
	target funcTarget,
	key allowKey,
	imports map[string]string,
	allowlist map[allowKey]stateMachineAllowEntry,
	res *scanResult,
) {
	startLine := fset.Position(target.body.Lbrace).Line
	endLine := fset.Position(target.body.Rbrace).Line
	lineSpan := endLine - startLine + 1
	if lineSpan < oversizedStateMachineMinLines {
		return
	}

	stats := inspectByteScanningStats(target.body, imports)
	if target.isWriterMethod {
		if stats.forLoops == 0 && stats.numericIndexOps == 0 && stats.bytesIndexCalls == 0 {
			return
		}
	} else {
		//Why: Require explicit character/byte literal comparisons (>= 3) plus numeric indexing
		// and a loop to distinguish genuine byte-indexing state-machine parsers from normal
		// business logic. Intentionally do NOT auto-exempt based on unrelated vetted calls
		// (e.g. json.Valid/json.Unmarshal) — oversized byte state machines require explicit
		// review and a pinned budget in reviewedByteStateMachineAllowlist.
		if !hasByteOrStringParam(target.funcType) || stats.forLoops == 0 || stats.numericIndexOps == 0 || stats.charLiterals < 3 {
			return
		}
	}

	if entry, allowed := allowlist[key]; allowed {
		res.matchedStateAllow[key] = true
		if lineSpan <= entry.maxLines {
			return
		}
		res.violations = append(res.violations, violation{
			Rule: ruleOversizedByteStateMachine,
			File: key.File,
			Line: startLine,
			Func: key.Func,
			Msg:  fmt.Sprintf("allowlisted byte state machine grew to %d lines (budget %d); split/replace with stdlib/vetted library or re-review budget in reviewedByteStateMachineAllowlist", lineSpan, entry.maxLines),
		})
		return
	}
	kind := "byte-indexing state machine"
	if target.isWriterMethod {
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

func hasByteOrStringParam(ft *ast.FuncType) bool {
	if ft == nil || ft.Params == nil {
		return false
	}
	for _, field := range ft.Params.List {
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

// Why: Match only known parse/decode entrypoints on vetted imports, chained calls rooted
// at a vetted package alias (e.g. goldmark.DefaultParser().Parse(...)), and methods on
// parameters/locals originating from vetted packages (e.g. *json.Decoder, *git.Repository),
// so calling an unrelated helper (e.g. json.Marshal) cannot exempt a hand-rolled parser.
func callsVettedParser(ft *ast.FuncType, body *ast.BlockStmt, imports map[string]string, spec formatSpec) bool {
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
	allowedMethods := make(map[string]bool, len(spec.parseMethods))
	for _, name := range spec.parseMethods {
		allowedMethods[name] = true
	}

	vettedVars := make(map[string]bool)
	if ft != nil && ft.Params != nil {
		for _, field := range ft.Params.List {
			if exprUsesPackageAlias(field.Type, activeAliases) {
				for _, name := range field.Names {
					vettedVars[name.Name] = true
				}
			}
		}
	}
	// Track locals initialized from vetted package calls (e.g. p := goldmark.DefaultParser()).
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if i < len(node.Lhs) {
					if ident, ok := node.Lhs[i].(*ast.Ident); ok {
						if root := rootIdentOfExpr(rhs); activeAliases[root] || vettedVars[root] {
							vettedVars[ident.Name] = true
						}
					}
				}
			}
		case *ast.ValueSpec:
			for i, rhs := range node.Values {
				if i < len(node.Names) {
					if root := rootIdentOfExpr(rhs); activeAliases[root] || vettedVars[root] {
						vettedVars[node.Names[i].Name] = true
					}
				}
			}
		}
		return true
	})

	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if ident, ok := sel.X.(*ast.Ident); ok {
			if activeAliases[ident.Name] && allowedFuncs[sel.Sel.Name] {
				found = true
				return false
			}
			if vettedVars[ident.Name] && allowedMethods[sel.Sel.Name] {
				found = true
				return false
			}
		} else if root := rootIdentOfExpr(sel.X); (activeAliases[root] || vettedVars[root]) && allowedMethods[sel.Sel.Name] {
			found = true
			return false
		}
		return true
	})
	return found
}

func rootIdentOfExpr(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return rootIdentOfExpr(e.X)
	case *ast.CallExpr:
		return rootIdentOfExpr(e.Fun)
	case *ast.ParenExpr:
		return rootIdentOfExpr(e.X)
	case *ast.StarExpr:
		return rootIdentOfExpr(e.X)
	default:
		return ""
	}
}

func exprUsesPackageAlias(expr ast.Expr, aliases map[string]bool) bool {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return exprUsesPackageAlias(t.X, aliases)
	case *ast.SelectorExpr:
		if ident, ok := t.X.(*ast.Ident); ok {
			return aliases[ident.Name]
		}
	}
	return false
}

func checkUnannotatedHandRolledFunc(
	fset *token.FileSet,
	file *ast.File,
	target funcTarget,
	key allowKey,
	imports map[string]string,
	res *scanResult,
) {
	spec, matched := matchStandardFormatParserName(target.name)
	if !matched || callsVettedParser(target.funcType, target.body, imports, spec) {
		return
	}
	stats := inspectByteScanningStats(target.body, imports)
	hasManualParsing := stats.forLoops >= 1 && (stats.numericIndexOps > 0 || stats.charLiterals > 0 || stats.bytesIndexCalls > 0 || stats.stringScanCalls > 0)
	if !hasManualParsing || hasHandRolledWhyComment(fset, file, target) {
		return
	}

	res.violations = append(res.violations, violation{
		Rule: ruleUnannotatedHandRolled,
		File: key.File,
		Line: fset.Position(target.startPos).Line,
		Func: key.Func,
		Msg:  fmt.Sprintf("possible hand-rolled %s parser without vetted library (%s) or explicit //Why: hand-rolled justification", spec.name, strings.Join(spec.vettedImports, ", ")),
	})
}

func matchStandardFormatParserName(name string) (formatSpec, bool) {
	lower := strings.ToLower(name)
	hasVerb := false
	for _, seg := range strings.Split(lower, "_") {
		for _, v := range parserVerbs {
			if strings.HasPrefix(seg, v) {
				hasVerb = true
				break
			}
		}
		if hasVerb {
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
// preceding detached comment strictly after the previous declaration/statement end line,
// or a leading body comment before the first statement — preventing comments from adjacent
// functions or deep nested closures from accidentally exempting a parser.
func hasHandRolledWhyComment(fset *token.FileSet, file *ast.File, target funcTarget) bool {
	if target.doc != nil {
		for _, c := range target.doc.List {
			if isHandRolledWhyText(c.Text) {
				return true
			}
		}
	}
	fnLine := fset.Position(target.startPos).Line
	bodyOpenLine := fset.Position(target.body.Lbrace).Line
	firstStmtLine := fset.Position(target.body.Rbrace).Line
	if len(target.body.List) > 0 {
		firstStmtLine = fset.Position(target.body.List[0].Pos()).Line
	}

	for _, cg := range file.Comments {
		cgStart := fset.Position(cg.Pos()).Line
		cgEnd := fset.Position(cg.End()).Line
		isPreceding := cgStart > target.prevDeclEndLine && cgEnd < fnLine && fnLine-cgEnd <= 2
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
		if rest, ok := strings.CutPrefix(lower, "why:"); ok {
			if strings.HasPrefix(strings.TrimSpace(rest), "hand-rolled") {
				return true
			}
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

	//Why: Recursively walk the entire repository root (skipping only .git, hidden dirs,
	// vendor, node_modules, and testdata) so future top-level packages (e.g. pkg/, tools/)
	// are automatically covered by the guardrail.
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "node_modules") {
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
		t.Fatalf("walk repo root: %v", err)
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

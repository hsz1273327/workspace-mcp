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
	ruleUnallowlistedExecCommand  = "unallowlisted-subprocess-import"
	ruleGitPlumbingCLI            = "git-plumbing-cli"
	ruleOversizedByteStateMachine = "oversized-byte-state-machine"
	ruleUnannotatedHandRolled     = "unannotated-hand-rolled-parser"

	//Why: 60 lines is the threshold where a hand-rolled io.Writer or byte-indexing
	// state machine stops being a trivial helper and becomes an unmaintainable parser
	// (e.g. #284 batchBlobPrefixWriter.Write).
	oversizedStateMachineMinLines = 60

	pkgInitScope = "<package-init>"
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

// restrictedSubprocessImports lists packages whose imports are controlled by
// reviewedSubprocessImportAllowlist (compiler-enforced file-level import boundary).
//
// Why: Enforcing the boundary at `import` declarations eliminates the infinite
// Go syntax whack-a-mole of enumerating `exec.Cmd` construction forms (new,
// zero-value var, named return, struct embedding, slices, type aliases).
// Rules 1B, 2, and 3 below are best-effort regression lints against accidental
// hand-rolled parsers during normal development, not an adversarial sandbox.
var restrictedSubprocessImports = map[string]bool{
	"os/exec":               true,
	"syscall":               true,
	"golang.org/x/sys/unix": true,
}

// reviewedSubprocessImportAllowlist maps each production file permitted to import
// restricted subprocess/syscall packages to the exact subset it may import.
// Local //Why: comments cannot bypass this rule, and every entry/package is
// checked for staleness.
var reviewedSubprocessImportAllowlist = map[string][]string{
	"cmd/workspace-mcp/main.go":                 {"syscall"},
	"internal/mcp/audit_error.go":               {"os/exec", "syscall"},
	"internal/mcp/dispatch.go":                  {"os/exec"},
	"internal/mcp/review.go":                    {"os/exec"},
	"internal/mcp/server_tools.go":              {"os/exec"},
	"internal/procutil/pgid_other.go":           {"os/exec", "syscall"},
	"internal/procutil/pgid_unix.go":            {"os/exec", "syscall"},
	"internal/procutil/pidfd_linux.go":          {"golang.org/x/sys/unix", "os/exec", "syscall"},
	"internal/procutil/pidfd_other.go":          {"os/exec", "syscall"},
	"internal/procutil/procutil.go":             {"os/exec", "syscall"},
	"internal/procutil/reap_guard.go":           {"os/exec"},
	"internal/procutil/tagged_linux.go":         {"golang.org/x/sys/unix", "syscall"},
	"internal/procutil/tagged_other.go":         {"syscall"},
	"internal/procutil/wait_bsd.go":             {"golang.org/x/sys/unix", "os/exec"},
	"internal/procutil/wait_linux.go":           {"golang.org/x/sys/unix", "os/exec"},
	"internal/procutil/wait_other.go":           {"os/exec"},
	"internal/runtime/control.go":               {"os/exec"},
	"internal/runtime/preview.go":               {"os/exec"},
	"internal/runtime/runtime.go":               {"os/exec"},
	"internal/safefs/open_unix.go":              {"golang.org/x/sys/unix"},
	"internal/security/git_safe_config.go":      {"os/exec"},
	"internal/security/landlock_linux.go":       {"os/exec", "syscall"},
	"internal/security/landlock_other.go":       {"os/exec"},
	"internal/security/safefs_linux.go":         {"golang.org/x/sys/unix"},
	"internal/security/safefs_unix.go":          {"golang.org/x/sys/unix", "syscall"},
	"internal/sideload/publish/syncdir_unix.go": {"syscall"},
	"internal/subagent/driver.go":               {"os/exec"},
	"internal/subagent/engine.go":               {"os/exec"},
	"internal/subagent/review_git.go":           {"os/exec"},
	"internal/subagent/runner_direct.go":        {"os/exec", "syscall"},
	"internal/subagent/runner_docker.go":        {"os/exec", "syscall"},
	"internal/task/bg_watch.go":                 {"os/exec", "syscall"},
	"internal/task/clone_repo.go":               {"os/exec", "syscall"},
	"internal/task/devcontainer_control.go":     {"os/exec"},
	"internal/task/external_bg.go":              {"os/exec"},
	"internal/task/forge_workflow_gate.go":      {"os/exec"},
	"internal/task/git_commit_msg.go":           {"os/exec"},
	"internal/task/git_commit_policy.go":        {"os/exec"},
	"internal/task/git_release_policy.go":       {"os/exec"},
	"internal/task/git_workflow_bg.go":          {"os/exec"},
	"internal/task/manager.go":                  {"os/exec"},
	"internal/task/runtime_ops.go":              {"os/exec"},
	"internal/task/runtime_ops_gc.go":           {"os/exec"},
	"internal/task/supervisor.go":               {"os/exec"},
	"internal/task/supervisor_lifecycle.go":     {"syscall"},
	"internal/task/sync_exec.go":                {"os/exec", "syscall"},
	"internal/workspace/search_git.go":          {"os/exec"},
}

// reviewedGitPlumbingAllowlist lists the only production scopes permitted to reference
// banned git plumbing subcommand literals (cat-file, ls-tree, ls-files).
// Local //Why: comments cannot bypass ruleGitPlumbingCLI, and every listed subcommand
// is checked for staleness.
var reviewedGitPlumbingAllowlist = map[allowKey]gitPlumbingAllowEntry{
	{File: "internal/security/git_safe.go", Func: "IsReadOnlyGitSubcommand"}: {
		subcommands: []string{"ls-files"},
		reason:      "read-only git subcommand classifier (does not spawn subprocess)",
	},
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
	{File: "internal/config/load.go", Func: "emitJSONObject"}: {
		maxLines: 75,
		reason:   "YAML AST to JSON object emitter for strict schema validation",
	},
	{File: "internal/config/load.go", Func: "emitYAMLMappingJSON"}: {
		maxLines: 75,
		reason:   "YAML mapping node to JSON emitter for strict schema validation",
	},
	{File: "internal/config/validate_assets.go", Func: "validatePreviewConfig"}: {
		maxLines: 105,
		reason:   "preview config validation with host:port index check",
	},
	{File: "internal/config/validate_subagent.go", Func: "validateSubagentConfig"}: {
		maxLines: 200,
		reason:   "subagent config validation with env/path boundary checks",
	},
	{File: "internal/notify/email.go", Func: "NewEmailNotifier"}: {
		maxLines: 110,
		reason:   "SMTP email notifier config parser and header safety check",
	},
	{File: "internal/security/client_ip.go", Func: "ClientIPResolver.ClientIP"}: {
		maxLines: 75,
		reason:   "trusted proxy X-Forwarded-For IP chain resolver",
	},
	{File: "internal/subagent/log_compact_pi_content.go", Func: "compactAssistantContent"}: {
		maxLines: 110,
		reason:   "assistant content block compactor over decoded pi JSONL messages",
	},
	{File: "internal/subagent/review_shards.go", Func: "ParseReviewVerdict"}: {
		maxLines: 85,
		reason:   "review verdict marker extractor over subagent final summary",
	},
	{File: "internal/task/clone_repo_url.go", Func: "parseCanonicalCloneURLWithPolicy"}: {
		maxLines: 100,
		reason:   "canonical Git clone URL scheme/SCP-style policy validator",
	},
	{File: "internal/task/control_cli_policy.go", Func: "isOutsideWorkspaceFilePathInDir"}: {
		maxLines: 70,
		reason:   "control-plane CLI file path boundary checker",
	},
	{File: "internal/task/credentials_hosts.go", Func: "extractGitArgRemoteURLs"}: {
		maxLines: 75,
		reason:   "git argv remote URL extractor for credential scoping",
	},
	{File: "internal/task/git_commit_docs.go", Func: "inspectTopRelativeMarkdownLinks"}: {
		maxLines: 85,
		reason:   "bilingual README top language-switcher link inspector",
	},
	{File: "internal/workspace/read_file.go", Func: "Service.ReadFileContext"}: {
		maxLines: 160,
		reason:   "bounded line-window file reader with newline byte scanning",
	},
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
	{File: "internal/security/output.go", Func: "RedactValues"}: {
		maxLines: 120,
		reason:   "byte-level secret value redaction scanner",
	},
	{File: "internal/subagent/driver.go", Func: "redactSecretsWithJSONEscapes"}: {
		maxLines: 115,
		reason:   "multi-layer JSON-escaped secret redaction scanner",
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

var bannedGitPlumbingSubcommands = []string{"cat-file", "ls-tree", "ls-files"}

type formatSpec struct {
	name           string
	nameTokens     []string
	vettedImports  []string
	parseFuncs     []string
	constructors   []string
	builderMethods []string
	parseMethods   []string
}

var standardFormatSpecs = []formatSpec{
	//Why: Only direct parse/decode entrypoints belong in parseFuncs; predicate helpers
	// (e.g. json.Valid) and constructors alone must not exempt a function unless a
	// consuming parse method is also invoked in the same function body.
	{name: "JSON", nameTokens: []string{"json", "jsonc", "jsonl"}, vettedImports: []string{"encoding/json", "github.com/tailscale/hujson"}, parseFuncs: []string{"Unmarshal", "Parse", "Standardize"}, constructors: []string{"NewDecoder"}, parseMethods: []string{"Decode", "Token"}},
	{name: "CSV", nameTokens: []string{"csv"}, vettedImports: []string{"encoding/csv"}, constructors: []string{"NewReader"}, parseMethods: []string{"Read", "ReadAll"}},
	{name: "YAML", nameTokens: []string{"yaml", "yml"}, vettedImports: []string{"gopkg.in/yaml.v3", "gopkg.in/yaml.v2", "sigs.k8s.io/yaml", "github.com/goccy/go-yaml"}, parseFuncs: []string{"Unmarshal", "YAMLToJSON"}, constructors: []string{"NewDecoder"}, parseMethods: []string{"Decode"}},
	{name: "UnifiedDiff", nameTokens: []string{"unifieddiff", "gitdiff", "diffgit", "diffhunk"}, vettedImports: []string{"github.com/bluekeyes/go-gitdiff/gitdiff"}, parseFuncs: []string{"Parse"}},
	{name: "Markdown", nameTokens: []string{"markdown", "frontmatter"}, vettedImports: []string{"github.com/yuin/goldmark"}, parseFuncs: []string{"Convert"}, constructors: []string{"New", "DefaultParser"}, parseMethods: []string{"Parse", "Convert"}},
	{name: "Shell", nameTokens: []string{"shell", "dotenv"}, vettedImports: []string{"mvdan.cc/sh/v3/syntax", "github.com/google/shlex"}, parseFuncs: []string{"Split"}, constructors: []string{"NewParser"}, parseMethods: []string{"Parse"}},
	{name: "JWT", nameTokens: []string{"jwt", "jws"}, vettedImports: []string{"github.com/go-jose/go-jose/v4/jwt", "github.com/go-jose/go-jose/v4", "github.com/golang-jwt/jwt/v5", "github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt"}, parseFuncs: []string{"ParseSigned", "ParseSignedClaims", "ParseEncrypted", "Parse", "ParseWithClaims"}, constructors: []string{"NewParser"}, parseMethods: []string{"Parse", "ParseWithClaims", "Verify"}},
	{name: "GitConfig", nameTokens: []string{"gitconfig", "iniconfig"}, vettedImports: []string{"github.com/go-git/go-git/v5"}, constructors: []string{"PlainOpen", "Open"}, parseMethods: []string{"Config", "CommitObject", "TreeObject", "BlobObject"}},
	{name: "TOML", nameTokens: []string{"toml"}, vettedImports: []string{"github.com/BurntSushi/toml", "github.com/pelletier/go-toml"}, parseFuncs: []string{"Decode", "DecodeFile", "Unmarshal"}, constructors: []string{"NewDecoder"}, parseMethods: []string{"Decode"}},
	{name: "XML", nameTokens: []string{"xml"}, vettedImports: []string{"encoding/xml"}, parseFuncs: []string{"Unmarshal"}, constructors: []string{"NewDecoder", "NewTokenDecoder"}, parseMethods: []string{"Decode", "DecodeElement", "Token", "RawToken"}},
	{name: "HTML", nameTokens: []string{"html"}, vettedImports: []string{"golang.org/x/net/html", "html/template"}, parseFuncs: []string{"Parse", "ParseFragment", "ParseFiles", "ParseGlob", "ParseFS"}, constructors: []string{"NewTokenizer", "New"}, builderMethods: []string{"Funcs", "Option", "Delims"}, parseMethods: []string{"Next", "Token", "Parse", "ParseFiles", "ParseGlob", "ParseFS"}},
}

var parserVerbs = []string{
	"parse", "scan", "probe", "lex", "tokenize", "decode", "unmarshal", "extract", "read",
}

type scanOptions struct {
	subprocessImportAllow map[string][]string
	gitAllowlist          map[allowKey]gitPlumbingAllowEntry
	stateMachineAllowlist map[allowKey]stateMachineAllowEntry
}

type scanResult struct {
	violations         []violation
	matchedImportAllow map[string]map[string]bool
	matchedGitAllow    map[allowKey]map[string]bool
	matchedStateAllow  map[allowKey]bool
}

type fileImports struct {
	aliasToPath map[string]string
	dotPaths    map[string]bool
	allPaths    map[string]bool
}

func collectImports(file *ast.File) fileImports {
	fi := fileImports{
		aliasToPath: make(map[string]string, len(file.Imports)),
		dotPaths:    make(map[string]bool),
		allPaths:    make(map[string]bool, len(file.Imports)),
	}
	for _, imp := range file.Imports {
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if imp.Name != nil && imp.Name.Name == "_" {
			continue
		}
		fi.allPaths[pkgPath] = true
		if imp.Name != nil {
			if imp.Name.Name == "." {
				fi.dotPaths[pkgPath] = true
			} else {
				fi.aliasToPath[imp.Name.Name] = pkgPath
			}
			continue
		}
		fi.aliasToPath[defaultImportAlias(pkgPath)] = pkgPath
	}
	return fi
}

func defaultImportAlias(pkgPath string) string {
	parts := strings.Split(pkgPath, "/")
	last := parts[len(parts)-1]
	// Handle major-version suffixes like github.com/go-git/go-git/v5 or gopkg.in/yaml.v3.
	if len(parts) >= 2 && isVersionSegment(last) {
		last = parts[len(parts)-2]
	}
	if dot := strings.IndexByte(last, '.'); dot > 0 {
		last = last[:dot]
	}
	if idx := strings.LastIndexByte(last, '-'); idx >= 0 && idx+1 < len(last) {
		last = last[idx+1:]
	}
	return last
}

func isVersionSegment(seg string) bool {
	if len(seg) < 2 || seg[0] != 'v' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

func scanSource(relPath string, src []byte, opts scanOptions) (scanResult, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return scanResult{}, err
	}
	res := scanResult{
		matchedImportAllow: make(map[string]map[string]bool),
		matchedGitAllow:    make(map[allowKey]map[string]bool),
		matchedStateAllow:  make(map[allowKey]bool),
	}

	slashPath := filepath.ToSlash(relPath)
	imports := collectImports(file)
	cmap := ast.NewCommentMap(fset, file, file.Comments)

	checkSubprocessImportBoundary(fset, file, slashPath, imports, opts, &res)

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			funcName := formatFuncName(d)
			checkGitPlumbingLiterals(fset, slashPath, funcName, d.Body, opts, &res)
			checkOversizedStateMachine(fset, slashPath, funcName, d.Body, isIOWriterMethod(d), imports, opts, &res)
			checkUnannotatedHandRolledParser(fset, slashPath, funcName, d.Recv, d.Type, d.Body, collectNodeComments(d.Doc, cmap, d, d.Body), imports, &res)

		case *ast.GenDecl:
			if d.Tok != token.VAR && d.Tok != token.CONST {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, val := range vs.Values {
					scopeName := pkgInitScope
					if i < len(vs.Names) && vs.Names[i].Name != "_" {
						scopeName = vs.Names[i].Name
					}
					if fl, ok := val.(*ast.FuncLit); ok && fl.Body != nil {
						checkGitPlumbingLiterals(fset, slashPath, scopeName, fl.Body, opts, &res)
						checkOversizedStateMachine(fset, slashPath, scopeName, fl.Body, false, imports, opts, &res)
						checkUnannotatedHandRolledParser(fset, slashPath, scopeName, nil, fl.Type, fl.Body, collectNodeComments(vs.Doc, cmap, d, vs, fl, fl.Body), imports, &res)
						continue
					}
					checkGitPlumbingLiterals(fset, slashPath, pkgInitScope, val, opts, &res)
				}
			}
		}
	}

	return res, nil
}

// Rule 1A: Compiler-enforced file-level import allowlist on subprocess/syscall packages
// plus direct os.StartProcess rejection.
func checkSubprocessImportBoundary(fset *token.FileSet, file *ast.File, slashPath string, imports fileImports, opts scanOptions, res *scanResult) {
	allowedPkgs := opts.subprocessImportAllow[slashPath]
	for _, imp := range file.Imports {
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !restrictedSubprocessImports[pkgPath] {
			continue
		}
		if containsString(allowedPkgs, pkgPath) {
			if res.matchedImportAllow[slashPath] == nil {
				res.matchedImportAllow[slashPath] = make(map[string]bool)
			}
			res.matchedImportAllow[slashPath][pkgPath] = true
			continue
		}
		res.violations = append(res.violations, violation{
			Rule: ruleUnallowlistedExecCommand,
			File: slashPath,
			Line: fset.Position(imp.Pos()).Line,
			Func: pkgInitScope,
			Msg:  fmt.Sprintf("import %q is outside reviewedSubprocessImportAllowlist (local //Why: comments cannot bypass this rule)", pkgPath),
		})
	}
	//Why: Also reject direct syscall/unix spawn primitives (Exec/ForkExec/StartProcess)
	// even in files allowlisted at import level for syscall/unix, except for the
	// explicitly reviewed Landlock re-exec helper.
	restrictedSpawnSymbols := map[string]map[string]bool{
		"os":                        {"StartProcess": true},
		"syscall":                   {"Exec": true, "ForkExec": true, "StartProcess": true},
		"golang.org/x/sys/unix":     {"Exec": true, "ForkExec": true, "StartProcess": true},
	}
	allowedSyscallSpawn := map[allowKey]bool{
		{File: "internal/security/landlock_linux.go", Func: "MaybeRunLandlockHelper"}: true,
	}
	hasAnySpawnImport := imports.allPaths["os"] || imports.allPaths["syscall"] || imports.allPaths["golang.org/x/sys/unix"]
	if !hasAnySpawnImport {
		return
	}
	checkNode := func(root ast.Node, funcName string) {
		ast.Inspect(root, func(n ast.Node) bool {
			var hitPos token.Pos
			var hitPkg, hitSym string
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := node.X.(*ast.Ident); ok {
					pkg := imports.aliasToPath[id.Name]
					if restrictedSpawnSymbols[pkg][node.Sel.Name] {
						hitPos = node.Pos()
						hitPkg = pkg
						hitSym = node.Sel.Name
					}
				}
			case *ast.Ident:
				for pkg, syms := range restrictedSpawnSymbols {
					if imports.dotPaths[pkg] && syms[node.Name] {
						hitPos = node.Pos()
						hitPkg = pkg
						hitSym = node.Name
						break
					}
				}
			}
			if hitPos.IsValid() {
				if hitPkg == "syscall" && hitSym == "Exec" && allowedSyscallSpawn[allowKey{File: slashPath, Func: funcName}] {
					return true
				}
				res.violations = append(res.violations, violation{
					Rule: ruleUnallowlistedExecCommand,
					File: slashPath,
					Line: fset.Position(hitPos).Line,
					Func: funcName,
					Msg:  fmt.Sprintf("%s.%s is forbidden outside reviewedSubprocessImportAllowlist (local //Why: comments cannot bypass this rule)", hitPkg, hitSym),
				})
			}
			return true
		})
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				checkNode(d.Body, formatFuncName(d))
			}
		default:
			checkNode(d, pkgInitScope)
		}
	}
}

// Rule 1B: Default-deny allowlist on banned git plumbing subcommand literals.
func checkGitPlumbingLiterals(fset *token.FileSet, slashPath, funcName string, root ast.Node, opts scanOptions, res *scanResult) {
	key := allowKey{File: slashPath, Func: funcName}
	ast.Inspect(root, func(n ast.Node) bool {
		var expr ast.Expr
		switch node := n.(type) {
		case *ast.BinaryExpr:
			if node.Op == token.ADD {
				expr = node
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				expr = node
			}
		}
		if expr == nil {
			return true
		}
		val, ok := evalPureStringLiteral(expr)
		if !ok {
			return true
		}
		for _, subcmd := range matchBannedGitPlumbing(val) {
			if entry, allowed := opts.gitAllowlist[key]; allowed && entry.allows(subcmd) {
				if res.matchedGitAllow[key] == nil {
					res.matchedGitAllow[key] = make(map[string]bool)
				}
				res.matchedGitAllow[key][subcmd] = true
			} else {
				res.violations = append(res.violations, violation{
					Rule: ruleGitPlumbingCLI,
					File: slashPath,
					Line: fset.Position(expr.Pos()).Line,
					Func: funcName,
					Msg:  fmt.Sprintf("banned git plumbing subcommand %q is outside reviewedGitPlumbingAllowlist (use go-git/v5 in-process; local //Why: comments cannot bypass this rule)", subcmd),
				})
			}
		}
		// Skip child literals of an already-evaluated pure literal concatenation.
		_, isBinary := expr.(*ast.BinaryExpr)
		return !isBinary
	})
}

func evalPureStringLiteral(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalPureStringLiteral(e.X)
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, ok := evalPureStringLiteral(e.X)
		if !ok {
			return "", false
		}
		r, ok := evalPureStringLiteral(e.Y)
		if !ok {
			return "", false
		}
		return l + r, true
	default:
		return "", false
	}
}

func matchBannedGitPlumbing(val string) []string {
	fields := strings.FieldsFunc(strings.ToLower(val), func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '`':
			return true
		default:
			return false
		}
	})
	if len(fields) == 0 {
		return nil
	}
	var matched []string
	seen := make(map[string]bool)
	record := func(subcmd string) {
		if !seen[subcmd] {
			seen[subcmd] = true
			matched = append(matched, subcmd)
		}
	}
	first := strings.Trim(fields[0], `"'[]{},`)
	if containsString(bannedGitPlumbingSubcommands, first) {
		record(first)
	}
	seenGit := false
	for _, tok := range fields {
		clean := strings.Trim(tok, `"'[]{},`)
		if clean == "git" || strings.HasSuffix(clean, "/git") || strings.HasSuffix(clean, `\git`) || clean == "git.exe" {
			seenGit = true
			continue
		}
		if seenGit && containsString(bannedGitPlumbingSubcommands, clean) {
			record(clean)
		}
	}
	return matched
}

// Rule 2: No-bypass allowlist with pinned maxLines budget on oversized byte state machines.
func checkOversizedStateMachine(fset *token.FileSet, slashPath, funcName string, body *ast.BlockStmt, isWriter bool, imports fileImports, opts scanOptions, res *scanResult) {
	startLine := fset.Position(body.Pos()).Line
	endLine := fset.Position(body.End()).Line
	bodyLines := endLine - startLine + 1
	if bodyLines < oversizedStateMachineMinLines {
		return
	}
	if !isByteStateMachineBody(body, isWriter, imports) {
		return
	}
	key := allowKey{File: slashPath, Func: funcName}
	if entry, allowed := opts.stateMachineAllowlist[key]; allowed {
		res.matchedStateAllow[key] = true
		if bodyLines <= entry.maxLines {
			return
		}
		res.violations = append(res.violations, violation{
			Rule: ruleOversizedByteStateMachine,
			File: slashPath,
			Line: startLine,
			Func: funcName,
			Msg:  fmt.Sprintf("byte state machine grew to %d lines (allowlist cap %d; local //Why: comments cannot bypass this rule)", bodyLines, entry.maxLines),
		})
		return
	}
	res.violations = append(res.violations, violation{
		Rule: ruleOversizedByteStateMachine,
		File: slashPath,
		Line: startLine,
		Func: funcName,
		Msg:  fmt.Sprintf("oversized byte-level state machine (%d lines >= %d) is outside reviewedByteStateMachineAllowlist (local //Why: comments cannot bypass this rule)", bodyLines, oversizedStateMachineMinLines),
	})
}

func isByteScanIndexFunc(name string) bool {
	switch name {
	case "Index", "IndexByte", "IndexAny", "IndexRune", "IndexFunc", "LastIndex", "LastIndexByte", "LastIndexAny", "LastIndexFunc":
		return true
	default:
		return false
	}
}

func isByteStateMachineBody(body *ast.BlockStmt, isWriter bool, imports fileImports) bool {
	if isWriter {
		return true
	}

	hasIndexCall := false
	hasIndexExpr := false
	hasRangeStmt := false
	hasCharOrHexLit := false

	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.RangeStmt:
			hasRangeStmt = true
		case *ast.IndexExpr:
			if lit, ok := node.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				return true
			}
			hasIndexExpr = true
		case *ast.BasicLit:
			if node.Kind == token.CHAR || (node.Kind == token.INT && strings.HasPrefix(strings.ToLower(node.Value), "0x")) {
				hasCharOrHexLit = true
			}
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.SelectorExpr:
				id, ok := fn.X.(*ast.Ident)
				if !ok {
					return true
				}
				pkgPath := imports.aliasToPath[id.Name]
				if (pkgPath == "bytes" || pkgPath == "strings") && isByteScanIndexFunc(fn.Sel.Name) {
					hasIndexCall = true
				}
			case *ast.Ident:
				if (imports.dotPaths["bytes"] || imports.dotPaths["strings"]) && isByteScanIndexFunc(fn.Name) {
					hasIndexCall = true
				}
			}
		}
		return true
	})

	return hasIndexCall || ((hasIndexExpr || hasRangeStmt) && hasCharOrHexLit)
}

func isIOWriterMethod(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || fn.Name.Name != "Write" || fn.Type == nil {
		return false
	}
	if fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return false
	}
	arr, ok := fn.Type.Params.List[0].Type.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	elt, ok := arr.Elt.(*ast.Ident)
	if !ok || elt.Name != "byte" {
		return false
	}
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 2 {
		return false
	}
	r0, ok0 := fn.Type.Results.List[0].Type.(*ast.Ident)
	r1, ok1 := fn.Type.Results.List[1].Type.(*ast.Ident)
	return ok0 && ok1 && r0.Name == "int" && r1.Name == "error"
}

// Rule 3: Require vetted library parse entrypoint or `//Why: hand-rolled` rationale.
var manualStringParseFuncs = map[string]bool{
	"Split": true, "SplitN": true, "SplitAfter": true, "SplitAfterN": true,
	"Cut": true, "CutPrefix": true, "CutSuffix": true,
	"Index": true, "IndexByte": true, "IndexAny": true, "IndexRune": true, "IndexFunc": true,
	"LastIndex": true, "LastIndexByte": true, "LastIndexAny": true, "LastIndexFunc": true,
	"TrimPrefix": true, "TrimSuffix": true, "Fields": true, "FieldsFunc": true,
}

func hasManualParsingPrimitives(body *ast.BlockStmt, imports fileImports) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.SelectorExpr:
				id, ok := fn.X.(*ast.Ident)
				if !ok {
					return true
				}
				pkgPath := imports.aliasToPath[id.Name]
				if (pkgPath == "strings" || pkgPath == "bytes") && manualStringParseFuncs[fn.Sel.Name] {
					found = true
					return false
				}
				if (pkgPath == "bufio" && fn.Sel.Name == "NewScanner") ||
					(pkgPath == "regexp" && (fn.Sel.Name == "Compile" || fn.Sel.Name == "MustCompile")) {
					found = true
					return false
				}
			case *ast.Ident:
				if (imports.dotPaths["strings"] || imports.dotPaths["bytes"]) && manualStringParseFuncs[fn.Name] {
					found = true
					return false
				}
				if (imports.dotPaths["bufio"] && fn.Name == "NewScanner") ||
					(imports.dotPaths["regexp"] && (fn.Name == "Compile" || fn.Name == "MustCompile")) {
					found = true
					return false
				}
			}
		case *ast.ForStmt, *ast.RangeStmt:
			var loopBody *ast.BlockStmt
			if f, ok := node.(*ast.ForStmt); ok {
				loopBody = f.Body
			} else if r, ok := node.(*ast.RangeStmt); ok {
				loopBody = r.Body
			}
			if loopBody == nil {
				return true
			}
			ast.Inspect(loopBody, func(in ast.Node) bool {
				switch inner := in.(type) {
				case *ast.IndexExpr:
					if lit, ok := inner.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						return true
					}
					found = true
					return false
				case *ast.BasicLit:
					if inner.Kind == token.CHAR {
						found = true
						return false
					}
				}
				return true
			})
		}
		return true
	})
	return found
}

func checkUnannotatedHandRolledParser(fset *token.FileSet, slashPath, funcName string, recv *ast.FieldList, fnType *ast.FuncType, body *ast.BlockStmt, comments []*ast.CommentGroup, imports fileImports, res *scanResult) {
	spec, matched := matchStandardFormatParserName(funcName)
	if !matched {
		return
	}
	if !hasManualParsingPrimitives(body, imports) {
		return
	}
	if usesVettedParser(recv, fnType, body, spec, imports) {
		return
	}
	if hasHandRolledWhyComment(comments) {
		return
	}
	res.violations = append(res.violations, violation{
		Rule: ruleUnannotatedHandRolled,
		File: slashPath,
		Line: fset.Position(body.Pos()).Line,
		Func: funcName,
		Msg:  fmt.Sprintf("possible hand-rolled %s parser without vetted library call (%s) or `//Why: hand-rolled ...` rationale comment", spec.name, strings.Join(spec.vettedImports, ", ")),
	})
}

func matchStandardFormatParserName(funcName string) (formatSpec, bool) {
	base := funcName
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 {
		base = base[dot+1:]
	}
	tokens := splitIdentifierTokens(base)
	if len(tokens) < 2 {
		return formatSpec{}, false
	}
	//Why: Require the parser verb to lead the function name (e.g. parseJSON, scanGitConfig)
	// so non-parser helpers like isolatedGitConfigParseEnv do not falsely trigger.
	if !containsString(parserVerbs, tokens[0]) {
		return formatSpec{}, false
	}

	joined := strings.Join(tokens, "")
	for _, spec := range standardFormatSpecs {
		for _, ft := range spec.nameTokens {
			for _, tok := range tokens {
				if tok == ft {
					return spec, true
				}
			}
			// Match compound tokens like "git" + "config" -> "gitconfig", "diff" + "hunk" -> "diffhunk".
			if len(ft) >= 6 && strings.Contains(joined, ft) {
				return spec, true
			}
		}
	}
	return formatSpec{}, false
}

func splitIdentifierTokens(name string) []string {
	var tokens []string
	for _, part := range strings.Split(name, "_") {
		if part == "" {
			continue
		}
		runes := []rune(part)
		start := 0
		for i := 1; i < len(runes); i++ {
			prev := runes[i-1]
			curr := runes[i]
			var next rune
			if i+1 < len(runes) {
				next = runes[i+1]
			}
			isUpper := func(r rune) bool { return r >= 'A' && r <= 'Z' }
			isLower := func(r rune) bool { return r >= 'a' && r <= 'z' }
			isDigit := func(r rune) bool { return r >= '0' && r <= '9' }
			if (isLower(prev) && isUpper(curr)) ||
				(isUpper(prev) && isUpper(curr) && isLower(next)) ||
				(!isDigit(prev) && isDigit(curr)) ||
				(isDigit(prev) && !isDigit(curr)) {
				tokens = append(tokens, strings.ToLower(string(runes[start:i])))
				start = i
			}
		}
		tokens = append(tokens, strings.ToLower(string(runes[start:])))
	}
	return tokens
}

func usesVettedParser(recv *ast.FieldList, fnType *ast.FuncType, body *ast.BlockStmt, spec formatSpec, imports fileImports) bool {
	vettedAliases := make(map[string]bool)
	for _, vp := range spec.vettedImports {
		for alias, path := range imports.aliasToPath {
			if path == vp {
				vettedAliases[alias] = true
			}
		}
	}
	if len(vettedAliases) == 0 {
		return false
	}

	isVettedTypeExpr := func(expr ast.Expr) bool {
		for {
			switch t := expr.(type) {
			case *ast.StarExpr:
				expr = t.X
			case *ast.IndexExpr:
				expr = t.X
			case *ast.IndexListExpr:
				expr = t.X
			case *ast.SelectorExpr:
				id, ok := t.X.(*ast.Ident)
				return ok && vettedAliases[id.Name]
			default:
				return false
			}
		}
	}

	var isVettedConstructorCall func(expr ast.Expr) bool
	isVettedConstructorCall = func(expr ast.Expr) bool {
		call, ok := expr.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		if id, ok := sel.X.(*ast.Ident); ok {
			return vettedAliases[id.Name] && containsString(spec.constructors, sel.Sel.Name)
		}
		if len(spec.builderMethods) > 0 && containsString(spec.builderMethods, sel.Sel.Name) {
			return isVettedConstructorCall(sel.X)
		}
		return false
	}

	// Pass 1: Collect all locally declared/assigned names first and scrub shadowed
	// package aliases BEFORE evaluating any vetted types or constructor calls.
	//Why: Fail-closed conservative tainting avoids hand-rolling a Go lexical-scope
	// interpreter while preventing shadowed package aliases (e.g. `func(json fakeParser)`)
	// from seeding vettedIdents via `dec := json.NewDecoder(...)`.
	shadowedNames := make(map[string]bool)
	addFieldNames := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			for _, name := range field.Names {
				if name.Name != "_" {
					shadowedNames[name.Name] = true
				}
			}
		}
	}
	addFieldNames(recv)
	if fnType != nil {
		addFieldNames(fnType.TypeParams)
		addFieldNames(fnType.Params)
		addFieldNames(fnType.Results)
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range stmt.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
					shadowedNames[id.Name] = true
				}
			}
		case *ast.ValueSpec:
			for _, name := range stmt.Names {
				if name.Name != "_" {
					shadowedNames[name.Name] = true
				}
			}
		case *ast.RangeStmt:
			for _, expr := range []ast.Expr{stmt.Key, stmt.Value} {
				if id, ok := expr.(*ast.Ident); ok && id.Name != "_" {
					shadowedNames[id.Name] = true
				}
			}
		case *ast.FuncLit:
			if stmt.Type != nil {
				addFieldNames(stmt.Type.Params)
				addFieldNames(stmt.Type.Results)
			}
		case *ast.TypeSpec:
			if stmt.Name != nil && stmt.Name.Name != "_" {
				shadowedNames[stmt.Name.Name] = true
			}
		}
		return true
	})
	for name := range shadowedNames {
		delete(vettedAliases, name)
	}
	if len(vettedAliases) == 0 {
		return false
	}

	// Pass 2: Collect identifiers known to hold a vetted library receiver using
	// the scrubbed vettedAliases map:
	// (a) function receiver or parameters typed from a vetted import (e.g. *yaml.Node, *git.Repository),
	// (b) local variables initialized directly from a vetted constructor and never reassigned to another value.
	vettedIdents := make(map[string]bool)
	taintedIdents := make(map[string]bool)
	addTypedFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			isVetted := isVettedTypeExpr(field.Type)
			for _, name := range field.Names {
				if name.Name == "_" {
					continue
				}
				if isVetted {
					vettedIdents[name.Name] = true
				} else {
					taintedIdents[name.Name] = true
				}
			}
		}
	}
	addTypedFields(recv)
	if fnType != nil {
		addTypedFields(fnType.TypeParams)
		addTypedFields(fnType.Params)
		addTypedFields(fnType.Results)
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range stmt.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				var rhs ast.Expr
				if i < len(stmt.Rhs) {
					rhs = stmt.Rhs[i]
				} else if len(stmt.Rhs) == 1 {
					rhs = stmt.Rhs[0]
				}
				if i == 0 && rhs != nil && (isVettedConstructorCall(rhs) || isVettedMethodChainOn(rhs, vettedIdents, taintedIdents, spec)) {
					vettedIdents[id.Name] = true
				} else {
					taintedIdents[id.Name] = true
				}
			}
		case *ast.ValueSpec:
			for i, name := range stmt.Names {
				if name.Name == "_" {
					continue
				}
				if stmt.Type != nil && isVettedTypeExpr(stmt.Type) && len(stmt.Values) == 0 {
					vettedIdents[name.Name] = true
					continue
				}
				if i == 0 && len(stmt.Values) > 0 && isVettedConstructorCall(stmt.Values[0]) {
					vettedIdents[name.Name] = true
				} else {
					taintedIdents[name.Name] = true
				}
			}
		case *ast.RangeStmt:
			for _, expr := range []ast.Expr{stmt.Key, stmt.Value} {
				if id, ok := expr.(*ast.Ident); ok && id.Name != "_" {
					taintedIdents[id.Name] = true
				}
			}
		case *ast.FuncLit:
			if stmt.Type != nil {
				addTypedFields(stmt.Type.Params)
				addTypedFields(stmt.Type.Results)
			}
		case *ast.TypeSpec:
			if stmt.Name != nil && stmt.Name.Name != "_" {
				taintedIdents[stmt.Name.Name] = true
			}
		}
		return true
	})
	for name := range taintedIdents {
		delete(vettedIdents, name)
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
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		// 1. Direct vetted package parse function: json.Unmarshal(...), gitdiff.Parse(...)
		if id, ok := sel.X.(*ast.Ident); ok && vettedAliases[id.Name] && containsString(spec.parseFuncs, sel.Sel.Name) {
			found = true
			return false
		}
		// 2. Parse method on a vetted constructor chain or untainted vetted receiver variable/builder chain:
		//    csv.NewReader(...).Read(), template.New("t").Funcs(...).Parse(...), tmpl.Funcs(...).Parse(...), dec.Decode(...)
		if isVettedReceiverExpr(sel.X, isVettedConstructorCall, vettedIdents, spec) && containsString(spec.parseMethods, sel.Sel.Name) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isVettedReceiverExpr(expr ast.Expr, isCtor func(ast.Expr) bool, vettedIdents map[string]bool, spec formatSpec) bool {
	if id, ok := expr.(*ast.Ident); ok {
		return vettedIdents[id.Name]
	}
	if isCtor(expr) {
		return true
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if len(spec.builderMethods) > 0 && containsString(spec.builderMethods, sel.Sel.Name) {
		return isVettedReceiverExpr(sel.X, isCtor, vettedIdents, spec)
	}
	return false
}

// isVettedMethodChainOn reports whether expr is a builder or parse method chain
// rooted at an already-vetted identifier (e.g. `tmpl = tmpl.Funcs(...)` or
// `tmpl, err := tmpl.Parse(...)`), so idiomatic self-reassignment does not taint tmpl.
func isVettedMethodChainOn(expr ast.Expr, vettedIdents, taintedIdents map[string]bool, spec formatSpec) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if !containsString(spec.builderMethods, sel.Sel.Name) && !containsString(spec.parseMethods, sel.Sel.Name) {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		return vettedIdents[id.Name] && !taintedIdents[id.Name]
	}
	return isVettedMethodChainOn(sel.X, vettedIdents, taintedIdents, spec)
}

func collectNodeComments(doc *ast.CommentGroup, cmap ast.CommentMap, nodes ...ast.Node) []*ast.CommentGroup {
	var groups []*ast.CommentGroup
	if doc != nil {
		groups = append(groups, doc)
	}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if cgs := cmap[n]; len(cgs) > 0 {
			groups = append(groups, cgs...)
		}
		if blk, ok := n.(*ast.BlockStmt); ok && len(blk.List) > 0 {
			if cgs := cmap[blk.List[0]]; len(cgs) > 0 {
				groups = append(groups, cgs...)
			}
		}
	}
	return groups
}

func hasHandRolledWhyComment(groups []*ast.CommentGroup) bool {
	for _, cg := range groups {
		if cg == nil {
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

func isHandRolledWhyText(raw string) bool {
	text := strings.TrimSpace(raw)
	text = strings.TrimPrefix(text, "//")
	text = strings.TrimPrefix(text, "/*")
	text = strings.TrimSuffix(text, "*/")
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
		lower := strings.ToLower(trimmed)
		if !strings.HasPrefix(lower, "why:") {
			continue
		}
		rest := strings.TrimSpace(lower[len("why:"):])
		if strings.HasPrefix(rest, "hand-rolled") || strings.HasPrefix(rest, "hand rolled") {
			return true
		}
	}
	return false
}

func formatFuncName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	return recvTypeName(fn.Recv.List[0].Type) + "." + fn.Name.Name
}

func recvTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return recvTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvTypeName(t.X)
	case *ast.IndexListExpr:
		return recvTypeName(t.X)
	default:
		return ""
	}
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found from %s", dir)
		}
		dir = parent
	}
}

func TestRepoParserGuardrails(t *testing.T) {
	repoRoot := findRepoRoot(t)
	opts := scanOptions{
		subprocessImportAllow: reviewedSubprocessImportAllowlist,
		gitAllowlist:          reviewedGitPlumbingAllowlist,
		stateMachineAllowlist: reviewedByteStateMachineAllowlist,
	}

	var allViolations []violation
	matchedImport := make(map[string]map[string]bool)
	matchedGit := make(map[allowKey]map[string]bool)
	matchedState := make(map[allowKey]bool)

	for _, root := range []string{"cmd", "internal"} {
		absRoot := filepath.Join(repoRoot, root)
		if _, err := os.Stat(absRoot); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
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
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			res, err := scanSource(rel, src, opts)
			if err != nil {
				return fmt.Errorf("parse %s: %w", rel, err)
			}
			allViolations = append(allViolations, res.violations...)
			for fileKey, pkgs := range res.matchedImportAllow {
				if matchedImport[fileKey] == nil {
					matchedImport[fileKey] = make(map[string]bool)
				}
				for pkg := range pkgs {
					matchedImport[fileKey][pkg] = true
				}
			}
			for k, cmds := range res.matchedGitAllow {
				if matchedGit[k] == nil {
					matchedGit[k] = make(map[string]bool)
				}
				for cmd := range cmds {
					matchedGit[k][cmd] = true
				}
			}
			for k := range res.matchedStateAllow {
				matchedState[k] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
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

	for fileKey, pkgs := range opts.subprocessImportAllow {
		for _, pkg := range pkgs {
			if !matchedImport[fileKey][pkg] {
				t.Errorf("stale reviewedSubprocessImportAllowlist entry (import %q no longer present): %s", pkg, fileKey)
			}
		}
	}
	for key, entry := range opts.gitAllowlist {
		for _, sub := range entry.subcommands {
			if !matchedGit[key][sub] {
				t.Errorf("stale reviewedGitPlumbingAllowlist entry (subcommand %q no longer referenced): %s (%s)", sub, key.File, key.Func)
			}
		}
	}
	for key := range opts.stateMachineAllowlist {
		if !matchedState[key] {
			t.Errorf("stale reviewedByteStateMachineAllowlist entry (no longer triggers byte state machine rule): %s (%s)", key.File, key.Func)
		}
	}
}

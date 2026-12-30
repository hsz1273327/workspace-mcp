package guardrail

import (
	"fmt"
	"strings"
	"testing"
)

func assertViolations(t *testing.T, relPath, src string, opts scanOptions, wantRules ...string) {
	t.Helper()
	res, err := scanSource(relPath, []byte(src), opts)
	if err != nil {
		t.Fatalf("scanSource(%s): %v", relPath, err)
	}
	if len(wantRules) == 0 {
		if len(res.violations) > 0 {
			t.Fatalf("expected zero violations for %s, got: %v", relPath, res.violations)
		}
		return
	}
	for _, want := range wantRules {
		found := false
		for _, v := range res.violations {
			if v.Rule == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected rule %q violation for %s, got: %v", want, relPath, res.violations)
		}
	}
}

func TestSeeds259And257_HandRolledStandardFormatParsers(t *testing.T) {
	emptyOpts := scanOptions{}

	// Red seed (#259 da6a3bd style): hand-rolled JSON line scanner without encoding/json or //Why: hand-rolled.
	redJSON := `package sample
import "strings"
func parseJSONLine(line string) string {
	k, _, _ := strings.Cut(line, ":")
	return k
}
`
	assertViolations(t, "internal/sample/json.go", redJSON, emptyOpts, ruleUnannotatedHandRolled)

	// Red seed: json.Valid predicate alone or unused NewDecoder must NOT exempt hand-rolled parser.
	redJSONPred := `package sample
import (
	"encoding/json"
	"strings"
)
func parseJSONPayload(raw string) bool {
	_ = json.NewDecoder(strings.NewReader(raw))
	_ = strings.Split(raw, ",")
	return json.Valid([]byte(raw))
}
`
	assertViolations(t, "internal/sample/json_pred.go", redJSONPred, emptyOpts, ruleUnannotatedHandRolled)

	// Red seed: generic //Why: comment without "hand-rolled" must NOT exempt.
	redGenericWhy := `package sample
import "strings"
//Why: performance optimization
func decodeYAMLBlock(raw string) []string { return strings.Split(raw, "\n") }
`
	assertViolations(t, "internal/sample/yaml_why.go", redGenericWhy, emptyOpts, ruleUnannotatedHandRolled)

	// Green seed (#259 432dca9 style): vetted encoding/json.Unmarshal.
	greenJSON := `package sample
import "encoding/json"
func parseJSONLine(raw []byte, dst any) error {
	return json.Unmarshal(raw, dst)
}
`
	assertViolations(t, "internal/sample/json_ok.go", greenJSON, emptyOpts)

	// Green seed: vetted constructor + consuming parse method.
	greenJSONDecoder := `package sample
import (
	"encoding/json"
	"strings"
)
func decodeJSONStream(raw string, dst any) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	return dec.Decode(dst)
}
`
	assertViolations(t, "internal/sample/json_dec.go", greenJSONDecoder, emptyOpts)

	// Green seed: explicit //Why: hand-rolled rationale attached via doc comment.
	greenAnnotated := `package sample
import "strings"
//Why: hand-rolled byte-offset-preserving escape scanner because encoding/json hides raw offsets.
func decodeJSONEscape(raw string) []string { return strings.Split(raw, "\\") }
`
	assertViolations(t, "internal/sample/json_why.go", greenAnnotated, emptyOpts)

	// Red seeds (#257): unannotated hand-rolled UnifiedDiff, CSV, YAML, Shell parsers.
	redDiff := `package sample
import "strings"
func parseUnifiedDiff(raw string) []string { return strings.Split(raw, "@@") }
`
	assertViolations(t, "internal/sample/diff.go", redDiff, emptyOpts, ruleUnannotatedHandRolled)

	redCSV := `package sample
import "strings"
func parseCSVRow(raw string) []string { return strings.Split(raw, ",") }
`
	assertViolations(t, "internal/sample/csv.go", redCSV, emptyOpts, ruleUnannotatedHandRolled)

	redShell := `package sample
import "strings"
func tokenizeShellLine(raw string) []string { return strings.Fields(raw) }
`
	assertViolations(t, "internal/sample/shell.go", redShell, emptyOpts, ruleUnannotatedHandRolled)

	// Green seeds (#257): vetted libraries.
	greenDiff := `package sample
import (
	"strings"
	"github.com/bluekeyes/go-gitdiff/gitdiff"
)
func parseUnifiedDiff(raw string) ([]*gitdiff.File, error) {
	files, _, err := gitdiff.Parse(strings.NewReader(raw))
	return files, err
}
`
	assertViolations(t, "internal/sample/diff_ok.go", greenDiff, emptyOpts)

	greenCSV := `package sample
import (
	"encoding/csv"
	"strings"
)
func parseCSVRow(raw string) ([]string, error) {
	return csv.NewReader(strings.NewReader(raw)).Read()
}
`
	assertViolations(t, "internal/sample/csv_ok.go", greenCSV, emptyOpts)

	greenShell := `package sample
import (
	"strings"
	"mvdan.cc/sh/v3/syntax"
)
func tokenizeShellLine(raw string) (*syntax.File, error) {
	return syntax.NewParser().Parse(strings.NewReader(raw), "")
}
`
	assertViolations(t, "internal/sample/shell_ok.go", greenShell, emptyOpts)
}

func TestSeeds284_AllowlistExecAndGitPlumbingNoBypass(t *testing.T) {
	emptyOpts := scanOptions{}

	// Red seed (#284): unallowlisted exec.Command with obfuscated git plumbing args + local //Why: comment.
	// Allowlist-first Rule 1A blocks the unallowlisted subprocess spawn regardless of string obfuscation!
	redObfuscatedExec := `package sample
import (
	"fmt"
	"os/exec"
)
//Why: hand-rolled legacy wrapper
func loadBlobs(dir string) ([]byte, error) {
	sub := fmt.Sprintf("cat-%s", "file")
	cmd := exec.Command("git", sub, "--batch")
	cmd.Dir = dir
	return cmd.Output()
}
`
	assertViolations(t, "internal/sample/git_obf.go", redObfuscatedExec, emptyOpts, ruleUnallowlistedExecCommand)

	// Red seed: function-value aliasing of exec.Command is also blocked by Rule 1A.
	redAliasExec := `package sample
import "os/exec"
func spawnAlias() *exec.Cmd {
	mk := exec.Command
	return mk("git", "status")
}
`
	assertViolations(t, "internal/sample/git_alias.go", redAliasExec, emptyOpts, ruleUnallowlistedExecCommand)

	// Red seed: dot-imported os/exec and &exec.Cmd{} composite literal are also blocked.
	redDotExec := `package sample
import . "os/exec"
func spawnHidden() *Cmd {
	return &Cmd{Path: "git"}
}
`
	assertViolations(t, "internal/sample/git_dot.go", redDotExec, emptyOpts, ruleUnallowlistedExecCommand)

	// Red seed (#284): wrapper calling ls-tree or pure literal concatenation "cat-" + "file",
	// even with local //Why: comment.
	redWrapper := `package sample
//Why: hand-rolled ls-tree wrapper
func listTree(run func(...string) string) string {
	_ = run("cat-" + "file", "--batch")
	return run("ls-tree", "-r", "-z", "HEAD")
}
`
	assertViolations(t, "internal/sample/git_wrap.go", redWrapper, emptyOpts, ruleGitPlumbingCLI)

	// Red seed: allowlisting ls-files does NOT allow cat-file in the same function.
	scopedOpts := scanOptions{
		gitAllowlist: map[allowKey]gitPlumbingAllowEntry{
			{File: "internal/sample/scoped.go", Func: "listTracked"}: {
				subcommands: []string{"ls-files"},
				reason:      "tracked files only",
			},
		},
	}
	redWrongSubcmd := `package sample
func listTracked(run func(...string) string) string {
	_ = run("ls-files", "-z")
	return run("cat-file", "--batch")
}
`
	assertViolations(t, "internal/sample/scoped.go", redWrongSubcmd, scopedOpts, ruleGitPlumbingCLI)

	// Green seed (#284): in-process go-git/v5 has zero os/exec calls and zero plumbing literals.
	greenGoGit := `package sample
import "github.com/go-git/go-git/v5"
func readGitConfig(repo *git.Repository) (any, error) {
	return repo.Config()
}
`
	assertViolations(t, "internal/sample/gogit_ok.go", greenGoGit, emptyOpts)
}

func TestSeeds284_OversizedByteStateMachineNoBypass(t *testing.T) {
	// Generate a 65-line io.Writer Write([]byte)(int, error) state machine modeled on #284 batchBlobPrefixWriter.
	var sb strings.Builder
	sb.WriteString("package sample\n")
	sb.WriteString("import \"bytes\"\n")
	sb.WriteString("type batchBlobPrefixWriter struct{ buf []byte }\n")
	sb.WriteString("//Why: hand-rolled streaming parser (must NOT bypass Rule 2)\n")
	sb.WriteString("func (w *batchBlobPrefixWriter) Write(p []byte) (int, error) {\n")
	sb.WriteString("\tfor len(p) > 0 {\n")
	sb.WriteString("\t\tidx := bytes.IndexByte(p, '\\n')\n")
	sb.WriteString("\t\tif idx < 0 { break }\n")
	for i := 0; i < 58; i++ {
		fmt.Fprintf(&sb, "\t\t_ = idx + %d\n", i)
	}
	sb.WriteString("\t\tp = p[idx+1:]\n")
	sb.WriteString("\t}\n")
	sb.WriteString("\treturn len(p), nil\n")
	sb.WriteString("}\n")
	redWriter := sb.String()

	// Red: unallowlisted oversized io.Writer fails even with local //Why: comment.
	assertViolations(t, "internal/sample/writer.go", redWriter, scanOptions{}, ruleOversizedByteStateMachine)

	// Red: allowlisted entry whose maxLines cap is exceeded still fails.
	tightOpts := scanOptions{
		stateMachineAllowlist: map[allowKey]stateMachineAllowEntry{
			{File: "internal/sample/writer.go", Func: "batchBlobPrefixWriter.Write"}: {
				maxLines: 62,
				reason:   "test cap",
			},
		},
	}
	assertViolations(t, "internal/sample/writer.go", redWriter, tightOpts, ruleOversizedByteStateMachine)

	// Green: allowlisted entry within maxLines passes.
	okOpts := scanOptions{
		stateMachineAllowlist: map[allowKey]stateMachineAllowEntry{
			{File: "internal/sample/writer.go", Func: "batchBlobPrefixWriter.Write"}: {
				maxLines: 80,
				reason:   "reviewed exception",
			},
		},
	}
	assertViolations(t, "internal/sample/writer.go", redWriter, okOpts)
}

func TestSeedsRev3534_BypassHardening(t *testing.T) {
	emptyOpts := scanOptions{}

	// Finding 1 Red seeds: new(exec.Cmd) and zero-value `var cmd exec.Cmd` (local & package-level).
	redNewExec := `package sample
import "os/exec"
func spawnNew() *exec.Cmd {
	cmd := new(exec.Cmd)
	cmd.Path = "git"
	return cmd
}
`
	assertViolations(t, "internal/sample/exec_new.go", redNewExec, emptyOpts, ruleUnallowlistedExecCommand)

	redVarExec := `package sample
import "os/exec"
func spawnZeroValue() error {
	var cmd exec.Cmd
	cmd.Path = "git"
	return cmd.Run()
}
`
	assertViolations(t, "internal/sample/exec_var.go", redVarExec, emptyOpts, ruleUnallowlistedExecCommand)

	redPkgVarExec := `package sample
import "os/exec"
var globalCmd exec.Cmd
`
	assertViolations(t, "internal/sample/exec_pkg_var.go", redPkgVarExec, emptyOpts, ruleUnallowlistedExecCommand)

	// Finding 2 Red seeds: unrelated .Decode()/.Config()/.Parse() with a vetted import used elsewhere.
	redUnrelatedYAML := `package sample
import (
	"strings"
	"gopkg.in/yaml.v3"
)
type fakeDec struct{}
func (fakeDec) Decode(any) error { return nil }
func otherFunc(b []byte) error { var x any; return yaml.Unmarshal(b, &x) }
func parseYAMLConfig(raw string) []string {
	var f fakeDec
	_ = f.Decode(nil)
	return strings.Split(raw, ":")
}
`
	assertViolations(t, "internal/sample/yaml_unrelated.go", redUnrelatedYAML, emptyOpts, ruleUnannotatedHandRolled)

	redUnrelatedGit := `package sample
import (
	"strings"
	"github.com/go-git/go-git/v5"
)
type fakeCfg struct{}
func (fakeCfg) Config() string { return "" }
func otherGit(r *git.Repository) (any, error) { return r.Config() }
func parseGitConfig(raw string) []string {
	var f fakeCfg
	_ = f.Config()
	return strings.Split(raw, "=")
}
`
	assertViolations(t, "internal/sample/git_unrelated.go", redUnrelatedGit, emptyOpts, ruleUnannotatedHandRolled)

	redUnrelatedMD := `package sample
import (
	"strings"
	"github.com/yuin/goldmark"
)
type fakeParser struct{}
func (fakeParser) Parse(string) {}
func otherMD(src []byte) error { return goldmark.Convert(src, nil) }
func parseMarkdownDoc(raw string) []string {
	var f fakeParser
	f.Parse(raw)
	return strings.Split(raw, "#")
}
`
	assertViolations(t, "internal/sample/md_unrelated.go", redUnrelatedMD, emptyOpts, ruleUnannotatedHandRolled)

	// Finding 3 Red seeds: parseDiffGitHeaderPaths, parseJSONL, and digit-separated parseJSON2.
	redDiffGit := `package sample
import "strings"
func parseDiffGitHeaderPaths(line string) []string {
	return strings.Fields(line)
}
`
	assertViolations(t, "internal/sample/diff_git.go", redDiffGit, emptyOpts, ruleUnannotatedHandRolled)

	redJSONL := `package sample
import "strings"
func parseJSONL(raw string) []string {
	return strings.Split(raw, "\n")
}
`
	assertViolations(t, "internal/sample/jsonl.go", redJSONL, emptyOpts, ruleUnannotatedHandRolled)

	redJSON2 := `package sample
import "strings"
func parseJSON2Payload(raw string) []string {
	return strings.Split(raw, ",")
}
`
	assertViolations(t, "internal/sample/json2.go", redJSON2, emptyOpts, ruleUnannotatedHandRolled)

	// Finding 4 Red seeds: goto-based state machine and strings.IndexByte without slice.
	var gotoSB strings.Builder
	gotoSB.WriteString("package sample\n")
	gotoSB.WriteString("func scanWithGoto(b []byte) int {\n")
	gotoSB.WriteString("\ti := 0\n")
	gotoSB.WriteString("loop:\n")
	gotoSB.WriteString("\tif i >= len(b) { return i }\n")
	gotoSB.WriteString("\tif b[i] == '/' || b[i] == '*' { i++; goto loop }\n")
	for i := 0; i < 58; i++ {
		fmt.Fprintf(&gotoSB, "\t_ = i + %d\n", i)
	}
	gotoSB.WriteString("\ti++\n\tgoto loop\n}\n")
	assertViolations(t, "internal/sample/sm_goto.go", gotoSB.String(), emptyOpts, ruleOversizedByteStateMachine)

	var strIdxSB strings.Builder
	strIdxSB.WriteString("package sample\n")
	strIdxSB.WriteString("import \"strings\"\n")
	strIdxSB.WriteString("func scanWithStringsIndexByte(s string) int {\n")
	strIdxSB.WriteString("\tidx := strings.IndexByte(s, '\\n')\n")
	for i := 0; i < 58; i++ {
		fmt.Fprintf(&strIdxSB, "\t_ = idx + %d\n", i)
	}
	strIdxSB.WriteString("\treturn idx\n}\n")
	assertViolations(t, "internal/sample/sm_stridx.go", strIdxSB.String(), emptyOpts, ruleOversizedByteStateMachine)
}

func TestSeedsRev3549_SpawnAliasShadowDotImportAndGlobalFlags(t *testing.T) {
	emptyOpts := scanOptions{}

	// Finding 1: os.StartProcess and syscall.ForkExec / syscall.Exec.
	redStartProcess := `package sample
import "os"
func spawnOS() (*os.Process, error) {
	return os.StartProcess("/usr/bin/git", []string{"git", "status"}, &os.ProcAttr{})
}
`
	assertViolations(t, "internal/sample/os_spawn.go", redStartProcess, emptyOpts, ruleUnallowlistedExecCommand)

	redForkExec := `package sample
import "syscall"
func spawnFork() (int, error) {
	return syscall.ForkExec("/usr/bin/git", []string{"git", "status"}, nil)
}
`
	assertViolations(t, "internal/sample/syscall_spawn.go", redForkExec, emptyOpts, ruleUnallowlistedExecCommand)

	// Finding 2: type alias / defined type of exec.Cmd.
	redTypeAlias := `package sample
import "os/exec"
type C = exec.Cmd
func spawnAliasType() *C {
	return new(C)
}
`
	assertViolations(t, "internal/sample/exec_type_alias.go", redTypeAlias, emptyOpts, ruleUnallowlistedExecCommand)

	// Finding 3: lexical shadowing of package alias (`json := fakeParser{}`) and zero-value shadow (`var dec fakeDecoder`).
	redShadowPkg := `package sample
import (
	"encoding/json"
	"strings"
)
type fakeParser struct{}
func (fakeParser) Unmarshal([]byte, any) error { return nil }
func otherJSON(b []byte, v any) error { return json.Unmarshal(b, v) }
func parseJSONShadowed(raw string) []string {
	json := fakeParser{}
	_ = json.Unmarshal([]byte(raw), nil)
	return strings.Split(raw, ",")
}
`
	assertViolations(t, "internal/sample/json_shadow_pkg.go", redShadowPkg, emptyOpts, ruleUnannotatedHandRolled)

	redShadowZero := `package sample
import (
	"encoding/json"
	"strings"
)
type fakeDecoder struct{}
func (fakeDecoder) Decode(any) error { return nil }
func parseJSONZeroShadow(dec *json.Decoder, raw string) []string {
	{
		var dec fakeDecoder
		_ = dec.Decode(nil)
	}
	return strings.Split(raw, ",")
}
`
	assertViolations(t, "internal/sample/json_shadow_zero.go", redShadowZero, emptyOpts, ruleUnannotatedHandRolled)

	// Finding 4: dot-imported strings/bytes in Rules 2 and 3.
	redDotStrings := `package sample
import . "strings"
func parseJSONDot(raw string) []string {
	return Split(raw, ",")
}
`
	assertViolations(t, "internal/sample/dot_strings.go", redDotStrings, emptyOpts, ruleUnannotatedHandRolled)

	var dotBytesSB strings.Builder
	dotBytesSB.WriteString("package sample\nimport . \"bytes\"\nfunc scanDotBytes(b []byte) int {\n")
	dotBytesSB.WriteString("\tidx := IndexByte(b, '\\n')\n")
	for i := 0; i < 58; i++ {
		fmt.Fprintf(&dotBytesSB, "\t_ = idx + %d\n", i)
	}
	dotBytesSB.WriteString("\treturn idx\n}\n")
	assertViolations(t, "internal/sample/dot_bytes.go", dotBytesSB.String(), emptyOpts, ruleOversizedByteStateMachine)

	// Finding 5: git global options before banned plumbing subcommand.
	redGlobalFlags := `package sample
func runShell(sh func(string)) {
	sh("git -C /repo ls-tree -r HEAD")
	sh("git --no-pager cat-file --batch")
}
`
	assertViolations(t, "internal/sample/git_global_flags.go", redGlobalFlags, emptyOpts, ruleGitPlumbingCLI)
}

func TestSeedsRev3564_ImportBoundaryRangeAndCutPrefix(t *testing.T) {
	emptyOpts := scanOptions{}

	// Rule 1A (import-level): ANY unallowlisted os/exec import (including named return / anonymous struct / slice) is blocked at import time.
	redNamedReturn := `package sample
import "os/exec"
func hidden() (cmd exec.Cmd) {
	cmd.Path = "git"
	return cmd
}
`
	assertViolations(t, "internal/sample/exec_named_ret.go", redNamedReturn, emptyOpts, ruleUnallowlistedExecCommand)

	// Rule 2: idiomatic `for _, b := range buf { switch b { case '"': ... } }` without IndexExpr.
	var rangeSB strings.Builder
	rangeSB.WriteString("package sample\nfunc scanRangeBytes(buf []byte) int {\n\tn := 0\n\tfor _, b := range buf {\n\t\tswitch b {\n\t\tcase '\"', '\\\\':\n\t\t\tn++\n\t\t}\n")
	for i := 0; i < 55; i++ {
		fmt.Fprintf(&rangeSB, "\t\t_ = n + %d\n", i)
	}
	rangeSB.WriteString("\t}\n\treturn n\n}\n")
	assertViolations(t, "internal/sample/sm_range.go", rangeSB.String(), emptyOpts, ruleOversizedByteStateMachine)

	// Rule 3: strings.CutPrefix / CutSuffix without a loop.
	redCutPrefix := `package sample
import "strings"
func parseJSONObject(raw string) string {
	s, _ := strings.CutPrefix(raw, "{")
	s, _ = strings.CutSuffix(s, "}")
	return s
}
`
	assertViolations(t, "internal/sample/json_cutprefix.go", redCutPrefix, emptyOpts, ruleUnannotatedHandRolled)
}

func TestSeedsRev3583_MultiPlumbingClosureShadowIndexAndVettedAPIs(t *testing.T) {
	emptyOpts := scanOptions{}

	// Medium #1: compound shell literal containing an allowlisted plumbing subcommand AND an unallowlisted one.
	lsFilesOnlyOpts := scanOptions{
		gitAllowlist: map[allowKey]gitPlumbingAllowEntry{
			{File: "internal/sample/git_multi.go", Func: "runMulti"}: {
				subcommands: []string{"ls-files"},
				reason:      "seed fixture",
			},
		},
	}
	redCompoundPlumbing := `package sample
func runMulti(sh func(string)) {
	sh("git ls-files -z && git cat-file --batch")
}
`
	assertViolations(t, "internal/sample/git_multi.go", redCompoundPlumbing, lsFilesOnlyOpts, ruleGitPlumbingCLI)

	// Medium #2: closure parameter and local type declaration shadowing a vetted import alias.
	redFuncLitShadow := `package sample
import (
	"encoding/json"
	"strings"
)
type fakeParser struct{}
func (fakeParser) Unmarshal([]byte, any) error { return nil }
func useReal(b []byte, v any) error { return json.Unmarshal(b, v) }
func parseJSONClosureShadow(raw string) []string {
	fn := func(json fakeParser) { _ = json.Unmarshal([]byte(raw), nil) }
	fn(fakeParser{})
	return strings.Split(raw, ",")
}
`
	assertViolations(t, "internal/sample/json_funclit_shadow.go", redFuncLitShadow, emptyOpts, ruleUnannotatedHandRolled)

	// Medium #3: 2-delimiter strings.Index / LastIndex scanner in Rule 2.
	var strIndexSB strings.Builder
	strIndexSB.WriteString("package sample\nimport \"strings\"\nfunc scanWithStringsIndex(s string) int {\n")
	strIndexSB.WriteString("\ti := strings.Index(s, \"--\")\n\tj := strings.LastIndex(s, \"++\")\n")
	for i := 0; i < 57; i++ {
		fmt.Fprintf(&strIndexSB, "\t_ = i + j + %d\n", i)
	}
	strIndexSB.WriteString("\treturn i + j\n}\n")
	assertViolations(t, "internal/sample/sm_str_index.go", strIndexSB.String(), emptyOpts, ruleOversizedByteStateMachine)

	// Medium #4: legitimate vetted entrypoints (html/template New+Parse, golang-jwt NewParser, encoding/xml NewTokenDecoder).
	greenHTMLTemplate := `package sample
import (
	"html/template"
	"strings"
)
func parseHTMLTemplate(raw string) (*template.Template, error) {
	clean := strings.TrimPrefix(raw, "\ufeff")
	return template.New("t").Parse(clean)
}
`
	assertViolations(t, "internal/sample/html_tmpl.go", greenHTMLTemplate, emptyOpts)

	greenJWTNewParser := `package sample
import (
	"github.com/golang-jwt/jwt"
	"strings"
)
func parseJWTWithParser(raw string) (any, error) {
	tok := strings.TrimPrefix(raw, "Bearer ")
	return jwt.NewParser().Parse(tok, nil)
}
`
	assertViolations(t, "internal/sample/jwt_newparser.go", greenJWTNewParser, emptyOpts)

	greenXMLTokenDecoder := `package sample
import (
	"encoding/xml"
	"strings"
)
func parseXMLTokens(tr xml.TokenReader, raw string) (xml.Token, error) {
	_ = strings.TrimPrefix(raw, "<")
	return xml.NewTokenDecoder(tr).Token()
}
`
	assertViolations(t, "internal/sample/xml_tokdec.go", greenXMLTokenDecoder, emptyOpts)
}

func TestSeedsRev3594_ShadowOrderSeparatorsGoJoseChainsAndIndexFunc(t *testing.T) {
	emptyOpts := scanOptions{}

	// Medium #1: shadowed package alias before constructor call must not fail open.
	redShadowConstructor := `package sample
import (
	"encoding/json"
	"strings"
)
type fakeParser struct{}
func (fakeParser) NewDecoder(string) fakeParser { return fakeParser{} }
func (fakeParser) Decode(any) error { return nil }
func useRealJSON(b []byte, v any) error { return json.Unmarshal(b, v) }
func parseJSONShadowCtor(json fakeParser, raw string) []string {
	dec := json.NewDecoder(raw)
	_ = dec.Decode(nil)
	return strings.Split(raw, ",")
}
`
	assertViolations(t, "internal/sample/json_shadow_ctor.go", redShadowConstructor, emptyOpts, ruleUnannotatedHandRolled)

	// Medium #2: no-space shell separators and quoted first token in Rule 1B (pinned independently).
	redNoSpaceSep := `package sample
func runNoSpace(sh func(string)) {
	sh("cd /repo&&git cat-file --batch")
}
`
	assertViolations(t, "internal/sample/git_nospace_sep.go", redNoSpaceSep, emptyOpts, ruleGitPlumbingCLI)

	redQuotedFirst := `package sample
func runQuoted(sh func(string)) {
	sh("'ls-tree' -r HEAD")
}
`
	assertViolations(t, "internal/sample/git_quoted_first.go", redQuotedFirst, emptyOpts, ruleGitPlumbingCLI)

	// Medium #3: real repo go-jose/v4/jwt subpackage with a manual primitive in the body.
	greenGoJoseJWT := `package sample
import (
	"github.com/go-jose/go-jose/v4/jwt"
	"strings"
)
func parseJWTGoJose(raw string) (any, error) {
	tok := strings.TrimPrefix(raw, "Bearer ")
	return jwt.ParseSigned(tok, nil)
}
`
	assertViolations(t, "internal/sample/jwt_gojose.go", greenGoJoseJWT, emptyOpts)

	// Medium #4: html/template builder chain (New -> Funcs -> Option -> Parse) with manual primitive.
	greenHTMLChain := `package sample
import (
	"html/template"
	"strings"
)
func parseHTMLTemplateChain(raw string) (*template.Template, error) {
	clean := strings.TrimPrefix(raw, "\ufeff")
	return template.New("t").Funcs(nil).Option("missingkey=zero").Parse(clean)
}
`
	assertViolations(t, "internal/sample/html_chain.go", greenHTMLChain, emptyOpts)

	// Medium #5: encoding/xml RawToken and DecodeElement entrypoints.
	greenXMLRawToken := `package sample
import (
	"encoding/xml"
	"strings"
)
func parseXMLRaw(r *xml.Decoder, raw string) (xml.Token, error) {
	_ = strings.TrimPrefix(raw, "<")
	return r.RawToken()
}
`
	assertViolations(t, "internal/sample/xml_rawtoken.go", greenXMLRawToken, emptyOpts)

	greenXMLDecodeElement := `package sample
import (
	"encoding/xml"
	"strings"
)
func parseXMLElement(r *xml.Decoder, start *xml.StartElement, raw string) error {
	_ = strings.TrimPrefix(raw, "<")
	var out any
	return r.DecodeElement(&out, start)
}
`
	assertViolations(t, "internal/sample/xml_decode_elem.go", greenXMLDecodeElement, emptyOpts)

	// Medium #6: bytes.IndexFunc, strings.IndexRune, strings.LastIndexFunc in Rule 2 & Rule 3.
	var idxFuncSB strings.Builder
	idxFuncSB.WriteString("package sample\nimport \"bytes\"\nfunc scanWithIndexFunc(b []byte) int {\n")
	idxFuncSB.WriteString("\ti := bytes.IndexFunc(b, func(r rune) bool { return r == '\\n' })\n")
	for i := 0; i < 58; i++ {
		fmt.Fprintf(&idxFuncSB, "\t_ = i + %d\n", i)
	}
	idxFuncSB.WriteString("\treturn i\n}\n")
	assertViolations(t, "internal/sample/sm_indexfunc.go", idxFuncSB.String(), emptyOpts, ruleOversizedByteStateMachine)
}

func TestSeedsRev3605_TemplateVarChainsAndIndependentIndexSeeds(t *testing.T) {
	emptyOpts := scanOptions{}

	// Medium #1a: two-step html/template variable builder chain (`tmpl := template.New("t"); return tmpl.Funcs(nil).Parse(clean)`).
	greenTmplVarBuilder := `package sample
import (
	"html/template"
	"strings"
)
func parseHTMLTemplateVarBuilder(raw string) (*template.Template, error) {
	clean := strings.TrimPrefix(raw, "\ufeff")
	tmpl := template.New("t")
	return tmpl.Funcs(nil).Parse(clean)
}
`
	assertViolations(t, "internal/sample/html_var_builder.go", greenTmplVarBuilder, emptyOpts)

	// Medium #1b: idiomatic `tmpl, err := tmpl.Parse(clean)` self-reassignment must stay green.
	greenTmplSelfReassign := `package sample
import (
	"html/template"
	"strings"
)
func parseHTMLTemplateSelfReassign(raw string) (*template.Template, error) {
	clean := strings.TrimPrefix(raw, "\ufeff")
	tmpl := template.New("t")
	tmpl, err := tmpl.Parse(clean)
	return tmpl, err
}
`
	assertViolations(t, "internal/sample/html_self_reassign.go", greenTmplSelfReassign, emptyOpts)

	// Medium #2a: independent Rule 2 seeds for strings.IndexRune and strings.LastIndexFunc.
	var idxRuneSB strings.Builder
	idxRuneSB.WriteString("package sample\nimport \"strings\"\nfunc scanWithIndexRune(s string) int {\n")
	idxRuneSB.WriteString("\ti := strings.IndexRune(s, '\\n')\n")
	for i := 0; i < 58; i++ {
		fmt.Fprintf(&idxRuneSB, "\t_ = i + %d\n", i)
	}
	idxRuneSB.WriteString("\treturn i\n}\n")
	assertViolations(t, "internal/sample/sm_indexrune.go", idxRuneSB.String(), emptyOpts, ruleOversizedByteStateMachine)

	var lastIdxFuncSB strings.Builder
	lastIdxFuncSB.WriteString("package sample\nimport \"strings\"\nfunc scanWithLastIndexFunc(s string) int {\n")
	lastIdxFuncSB.WriteString("\ti := strings.LastIndexFunc(s, func(r rune) bool { return r == ':' })\n")
	for i := 0; i < 58; i++ {
		fmt.Fprintf(&lastIdxFuncSB, "\t_ = i + %d\n", i)
	}
	lastIdxFuncSB.WriteString("\treturn i\n}\n")
	assertViolations(t, "internal/sample/sm_lastindexfunc.go", lastIdxFuncSB.String(), emptyOpts, ruleOversizedByteStateMachine)

	// Medium #2b: independent Rule 3 seeds for IndexFunc, LastIndexFunc, and IndexRune.
	redRule3IndexFunc := `package sample
import "bytes"
func parseJSONWithIndexFunc(b []byte) int {
	return bytes.IndexFunc(b, func(r rune) bool { return r == ':' })
}
`
	assertViolations(t, "internal/sample/r3_indexfunc.go", redRule3IndexFunc, emptyOpts, ruleUnannotatedHandRolled)

	redRule3LastIndexFunc := `package sample
import "strings"
func parseJSONWithLastIndexFunc(s string) int {
	return strings.LastIndexFunc(s, func(r rune) bool { return r == '}' })
}
`
	assertViolations(t, "internal/sample/r3_lastindexfunc.go", redRule3LastIndexFunc, emptyOpts, ruleUnannotatedHandRolled)

	redRule3IndexRune := `package sample
import "strings"
func parseJSONWithIndexRune(s string) int {
	return strings.IndexRune(s, ':')
}
`
	assertViolations(t, "internal/sample/r3_indexrune.go", redRule3IndexRune, emptyOpts, ruleUnannotatedHandRolled)
}

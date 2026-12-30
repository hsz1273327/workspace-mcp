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

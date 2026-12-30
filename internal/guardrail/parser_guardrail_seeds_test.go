package guardrail

import (
	"strings"
	"testing"
)

func TestRedToGreenSeeds_Issue259_JSONScanner(t *testing.T) {
	redSrc := `package sample

func probeJSONEventType(line []byte) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			return "string"
		}
	}
	return ""
}

func scanJSONStringEnd(raw []byte, start int) int {
	for i := start; i < len(raw); i++ {
		if raw[i] == '\\' {
			i++
			continue
		}
		if raw[i] == '"' {
			return i
		}
	}
	return -1
}
`
	redRes, err := scanSource("internal/sample/json_red.go", []byte(redSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan red seed: %v", err)
	}
	if len(redRes.violations) != 2 {
		t.Fatalf("expected 2 violations for #259 Red seed, got %d: %v", len(redRes.violations), redRes.violations)
	}
	for _, v := range redRes.violations {
		if v.Rule != ruleUnannotatedHandRolled {
			t.Errorf("expected rule %s, got %s", ruleUnannotatedHandRolled, v.Rule)
		}
	}

	// Green seed includes loop + byte indexing so it would fail without json.NewDecoder recognition.
	greenSrc := `package sample

import (
	"bytes"
	"encoding/json"
)

func decodeJSONEventTypePrefix(line []byte) string {
	dec := json.NewDecoder(bytes.NewReader(line))
	for i := 0; i < len(line); i++ {
		if line[i] == '{' {
			tok, err := dec.Token()
			if err != nil {
				return ""
			}
			if s, ok := tok.(string); ok {
				return s
			}
		}
	}
	return ""
}
`
	greenRes, err := scanSource("internal/sample/json_green.go", []byte(greenSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan green seed: %v", err)
	}
	if len(greenRes.violations) != 0 {
		t.Fatalf("expected 0 violations for #259 Green seed, got %v", greenRes.violations)
	}
}

func TestRedToGreenSeeds_Issue257_DiffAndGitConfig(t *testing.T) {
	redSrc := `package sample

import s "strings"

func parseUnifiedDiff(raw string) []string {
	var files []string
	for _, line := range s.Split(raw, "\n") {
		if s.HasPrefix(line, "+++ b/") {
			files = append(files, s.TrimPrefix(line, "+++ b/"))
		}
	}
	return files
}

func parseGitConfig(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range s.Split(raw, "\n") {
		if idx := s.IndexByte(line, '='); idx > 0 {
			out[s.TrimSpace(line[:idx])] = s.TrimSpace(line[idx+1:])
		}
	}
	return out
}
`
	redRes, err := scanSource("internal/sample/diff_red.go", []byte(redSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan red seed: %v", err)
	}
	if len(redRes.violations) != 2 {
		t.Fatalf("expected 2 violations for #257 Red seed (with aliased strings import), got %d: %v", len(redRes.violations), redRes.violations)
	}

	// Green seed includes a loop + prefix check so gitdiff.Parse recognition is genuinely exercised.
	greenSrc := `package sample

import (
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
)

func parseUnifiedDiff(raw string) (int, error) {
	files, _, err := gitdiff.Parse(strings.NewReader(raw))
	if err != nil {
		return 0, err
	}
	count := 0
	for _, f := range files {
		if strings.HasPrefix(f.NewName, "internal/") {
			count++
		}
	}
	return count, nil
}

//Why: hand-rolled NUL-record splitter for git config --list -z machine-readable output.
func parseGitConfig(raw string) map[string]string {
	out := make(map[string]string)
	for _, rec := range strings.Split(raw, "\x00") {
		if k, v, ok := strings.Cut(rec, "\n"); ok {
			out[k] = v
		}
	}
	return out
}
`
	greenRes, err := scanSource("internal/sample/diff_green.go", []byte(greenSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan green seed: %v", err)
	}
	if len(greenRes.violations) != 0 {
		t.Fatalf("expected 0 violations for #257 Green seed, got %v", greenRes.violations)
	}
}

func TestRedToGreenSeeds_Issue284_GitPlumbingAndOversizedWriterNoLocalBypass(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`package sample

import (
	"bytes"
	"os/exec"
)

//Why: hand-rolled attempt to bypass git plumbing CLI guardrail must fail.
func listTreeBlobs(ref string) error {
	_ = exec.Command("git", "ls-tree", "-r", "-z", ref)
	args := []string{"cat-file", "--batch"}
	_ = exec.Command("git", args...)
	return nil
}

type batchBlobPrefixWriter struct {
	state int
	buf   []byte
}

//Why: hand-rolled attempt to bypass oversized io.Writer.Write state machine guardrail must fail.
func (w *batchBlobPrefixWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		switch w.state {
		case 0:
			if idx := bytes.IndexByte(p, '\n'); idx >= 0 {
				w.buf = append(w.buf, p[:idx]...)
				p = p[idx+1:]
				w.state = 1
			} else {
				w.buf = append(w.buf, p...)
				return n, nil
			}
		case 1:
			if len(p) > 0 && p[0] == '\n' {
				p = p[1:]
				w.state = 0
			} else {
				p = p[1:]
			}
		}
`)
	for i := 0; i < 42; i++ {
		sb.WriteString("\t\t_ = len(w.buf)\n")
	}
	sb.WriteString("\t}\n\treturn n, nil\n}\n")

	redRes, err := scanSource("internal/sample/git_plumbing_red.go", []byte(sb.String()), scanOptions{})
	if err != nil {
		t.Fatalf("scan #284 red seed: %v", err)
	}

	var gotPlumbing, gotStateMachine int
	for _, v := range redRes.violations {
		switch v.Rule {
		case ruleGitPlumbingCLI:
			gotPlumbing++
		case ruleOversizedByteStateMachine:
			gotStateMachine++
		}
	}
	if gotPlumbing != 2 {
		t.Errorf("expected 2 %s violations (ls-tree + cat-file) despite //Why: comment, got %d (%v)", ruleGitPlumbingCLI, gotPlumbing, redRes.violations)
	}
	if gotStateMachine != 1 {
		t.Errorf("expected 1 %s violation despite //Why: comment, got %d (%v)", ruleOversizedByteStateMachine, gotStateMachine, redRes.violations)
	}

	// Green seed exercises go-git/v5 method call on *git.Repository with a parser-shaped name + loop.
	greenSrc := `package sample

import "github.com/go-git/go-git/v5"

func readGitConfigFromRepo(repo *git.Repository, raw []byte) (int, error) {
	cfg, err := repo.Config()
	if err != nil {
		return 0, err
	}
	n := len(cfg.Remotes)
	for i := 0; i < len(raw); i++ {
		if raw[i] == '=' {
			n++
		}
	}
	return n, nil
}
`
	greenRes, err := scanSource("internal/sample/git_plumbing_green.go", []byte(greenSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan #284 green seed: %v", err)
	}
	if len(greenRes.violations) != 0 {
		t.Fatalf("expected 0 violations for #284 Green seed using go-git/v5, got %v", greenRes.violations)
	}
}

func TestGuardrailBypassResistance(t *testing.T) {
	t.Run("git plumbing param/call-init conditional mutations, +=, fmt.Sprintf, and strings.TrimSpace", func(t *testing.T) {
		src := `package sample

import (
	"fmt"
	"os/exec"
	"strings"
)

const pkgSubcmd = "cat-file"

func compute() string { return "status" }

func sneakyPlumbing(cond bool, paramSub string) {
	sub := "ls-"
	sub += "files"
	_ = exec.Command("git", sub)

	if cond {
		paramSub = "cat-file"
	}
	_ = exec.Command("git", paramSub)

	dyn := compute()
	switch cond {
	case true:
		dyn = "ls-tree"
	}
	_ = exec.Command("git", dyn)

	_ = exec.Command("git", fmt.Sprintf("cat-file"))
	_ = exec.Command("git", strings.TrimSpace(" ls-files "))
	_ = exec.Command("git", pkgSubcmd)
}
`
		res, err := scanSource("internal/sample/sneaky_git.go", []byte(src), scanOptions{})
		if err != nil {
			t.Fatalf("scan sneaky git: %v", err)
		}
		if len(res.violations) < 7 {
			t.Fatalf("expected >= 7 %s violations (pkg const, +=, param mutation, call-init mutation, fmt.Sprintf, TrimSpace, const use), got %d: %v", ruleGitPlumbingCLI, len(res.violations), res.violations)
		}
	})

	t.Run("nested closure assignment does not bleed into outer safe command", func(t *testing.T) {
		src := `package sample

import "os/exec"

func outerSafe() {
	arg := "status"
	_ = func() {
		arg = "cat-file"
		_ = arg
	}
	_ = exec.Command("git", arg)
}
`
		res, err := scanSource("internal/sample/closure_scope.go", []byte(src), scanOptions{})
		if err != nil {
			t.Fatalf("scan closure scope: %v", err)
		}
		if len(res.violations) != 0 {
			t.Fatalf("expected 0 violations when outer arg is safe and closure never executes command, got %v", res.violations)
		}
	})

	t.Run("func literals inside composite literals, else-if, type-switch, and select are checked", func(t *testing.T) {
		src := `package sample

var parsers = map[string]func([]byte) bool{
	"json": func(raw []byte) bool {
		for i := 0; i < len(raw); i++ {
			if raw[i] == '{' {
				return true
			}
		}
		return false
	},
}

func branches(cond bool, v any, ch chan int) {
	if cond {
		_ = v
	} else if !cond {
		parseYAML := func(raw []byte) bool {
			for i := 0; i < len(raw); i++ {
				if raw[i] == ':' {
					return true
				}
			}
			return false
		}
		_ = parseYAML
	}

	switch v.(type) {
	case string:
		parseCSV := func(raw []byte) bool {
			for i := 0; i < len(raw); i++ {
				if raw[i] == ',' {
					return true
				}
			}
			return false
		}
		_ = parseCSV
	}

	select {
	case <-ch:
		parseTOML := func(raw []byte) bool {
			for i := 0; i < len(raw); i++ {
				if raw[i] == '=' {
					return true
				}
			}
			return false
		}
		_ = parseTOML
	}
}
`
		res, err := scanSource("internal/sample/funclit_branches.go", []byte(src), scanOptions{})
		if err != nil {
			t.Fatalf("scan funclit branches: %v", err)
		}
		if len(res.violations) != 4 {
			t.Fatalf("expected 4 %s violations across map literal, else-if, type-switch, and select, got %d: %v", ruleUnannotatedHandRolled, len(res.violations), res.violations)
		}
	})

	t.Run("unrelated vetted parser call json.Valid does not exempt oversized byte state machine", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString(`package sample

import "encoding/json"

//Why: hand-rolled cannot bypass oversized byte state machine even when calling json.Valid.
func scanCustomWireProtocol(raw []byte) []byte {
	_ = json.Valid(raw)
	var out []byte
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '"', '\\', '\n':
			out = append(out, raw[i])
		}
`)
		for i := 0; i < 55; i++ {
			sb.WriteString("\t\t_ = len(out)\n")
		}
		sb.WriteString("\t}\n\treturn out\n}\n")

		res, err := scanSource("internal/sample/vetted_crossformat_bypass.go", []byte(sb.String()), scanOptions{})
		if err != nil {
			t.Fatalf("scan cross-format bypass: %v", err)
		}
		var gotStateMachine int
		for _, v := range res.violations {
			if v.Rule == ruleOversizedByteStateMachine {
				gotStateMachine++
			}
		}
		if gotStateMachine != 1 {
			t.Fatalf("expected 1 %s violation when unrelated json.Valid is called, got %v", ruleOversizedByteStateMachine, res.violations)
		}
	})

	t.Run("annotated local parser closure with preceding //Why: hand-rolled is accepted", func(t *testing.T) {
		src := `package sample

func outer() {
	x := 1
	_ = x

	//Why: hand-rolled minimal JSON brace probe for unit fixture.
	parseJSONLocal := func(raw []byte) bool {
		for i := 0; i < len(raw); i++ {
			if raw[i] == '{' {
				return true
			}
		}
		return false
	}
	_ = parseJSONLocal
}
`
		res, err := scanSource("internal/sample/local_annotated.go", []byte(src), scanOptions{})
		if err != nil {
			t.Fatalf("scan local annotated closure: %v", err)
		}
		if len(res.violations) != 0 {
			t.Fatalf("expected 0 violations for annotated local parser closure, got %v", res.violations)
		}
	})

	t.Run("adjacent function trailing //Why: hand-rolled comment does not exempt next function", func(t *testing.T) {
		src := `package sample

func helper() {
	//Why: hand-rolled comment inside previous function must not bleed to next function.
}

func probeJSONPayload(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] == '{' {
			return true
		}
	}
	return false
}
`
		res, err := scanSource("internal/sample/comment_bleed.go", []byte(src), scanOptions{})
		if err != nil {
			t.Fatalf("scan comment bleed: %v", err)
		}
		if len(res.violations) != 1 || res.violations[0].Rule != ruleUnannotatedHandRolled {
			t.Fatalf("expected 1 %s violation despite previous function comment, got %v", ruleUnannotatedHandRolled, res.violations)
		}
	})
}

func TestAllowlistMatchingBudgetAndStaleDetection(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`package sample

import "os/exec"

func listFiles() error {
	_ = exec.Command("git", "ls-files", "-z")
	return nil
}

func scanStream(raw []byte) int {
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' || raw[i] == '\\' || raw[i] == '\n' {
			n++
		}
`)
	for i := 0; i < 55; i++ {
		sb.WriteString("\t\t_ = n\n")
	}
	sb.WriteString("\t}\n\treturn n\n}\n")

	allowedGit := allowKey{File: "internal/sample/allowed.go", Func: "listFiles"}
	staleGit := allowKey{File: "internal/sample/removed.go", Func: "oldHelper"}
	allowedState := allowKey{File: "internal/sample/allowed.go", Func: "scanStream"}
	staleState := allowKey{File: "internal/sample/removed.go", Func: "oldScanner"}

	opts := scanOptions{
		gitAllowlist: map[allowKey]gitPlumbingAllowEntry{
			allowedGit: {subcommands: []string{"ls-files"}, reason: "reviewed"},
			staleGit:   {subcommands: []string{"ls-files"}, reason: "stale"},
		},
		stateMachineAllowlist: map[allowKey]stateMachineAllowEntry{
			allowedState: {maxLines: 70, reason: "reviewed"},
			staleState:   {maxLines: 70, reason: "stale"},
		},
	}
	res, err := scanSource(allowedGit.File, []byte(sb.String()), opts)
	if err != nil {
		t.Fatalf("scan allowed source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations when allowlisted within budget, got %v", res.violations)
	}
	if !res.matchedGitAllow[allowedGit] || res.matchedGitAllow[staleGit] {
		t.Errorf("unexpected git allowlist match map: %v", res.matchedGitAllow)
	}
	if !res.matchedStateAllow[allowedState] || res.matchedStateAllow[staleState] {
		t.Errorf("unexpected state-machine allowlist match map: %v", res.matchedStateAllow)
	}

	// Negative check 1: adding cat-file to an ls-files-allowlisted function MUST fail.
	extraCmdSrc := `package sample

import "os/exec"

func listFiles() error {
	_ = exec.Command("git", "ls-files", "-z")
	_ = exec.Command("git", "cat-file", "--batch")
	return nil
}
`
	extraRes, err := scanSource(allowedGit.File, []byte(extraCmdSrc), opts)
	if err != nil {
		t.Fatalf("scan extra cmd source: %v", err)
	}
	if len(extraRes.violations) != 1 || extraRes.violations[0].Rule != ruleGitPlumbingCLI {
		t.Fatalf("expected 1 %s violation for unapproved cat-file inside ls-files-allowlisted func, got %v", ruleGitPlumbingCLI, extraRes.violations)
	}

	// Negative check 2: exceeding pinned maxLines budget on an allowlisted state machine MUST fail.
	tightOpts := scanOptions{
		gitAllowlist: opts.gitAllowlist,
		stateMachineAllowlist: map[allowKey]stateMachineAllowEntry{
			allowedState: {maxLines: 60, reason: "tight budget"},
		},
	}
	budgetRes, err := scanSource(allowedGit.File, []byte(sb.String()), tightOpts)
	if err != nil {
		t.Fatalf("scan tight budget source: %v", err)
	}
	if len(budgetRes.violations) != 1 || budgetRes.violations[0].Rule != ruleOversizedByteStateMachine {
		t.Fatalf("expected 1 %s violation when allowlisted state machine exceeds maxLines budget, got %v", ruleOversizedByteStateMachine, budgetRes.violations)
	}
}

func TestVersionedAndChainedVettedParserRecognition(t *testing.T) {
	if got := defaultImportAlias("gopkg.in/yaml.v3"); got != "yaml" {
		t.Fatalf("defaultImportAlias(gopkg.in/yaml.v3) = %q, want yaml", got)
	}
	if got := defaultImportAlias("github.com/go-git/go-git/v5"); got != "git" {
		t.Fatalf("defaultImportAlias(github.com/go-git/go-git/v5) = %q, want git", got)
	}

	// Exercises versioned import (gopkg.in/yaml.v3), chained call (goldmark.DefaultParser().Parse),
	// and decoder parameter method (*json.Decoder.Decode) alongside manual loops.
	greenSrc := `package sample

import (
	"encoding/json"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/text"
	"gopkg.in/yaml.v3"
)

func parseYAMLConfig(raw []byte) (map[string]any, error) {
	out := make(map[string]any)
	for i := 0; i < len(raw); i++ {
		if raw[i] == ':' {
			if err := yaml.Unmarshal(raw, &out); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func parseMarkdownLinks(raw []byte) int {
	doc := goldmark.DefaultParser().Parse(text.NewReader(raw))
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '[' && doc != nil {
			n++
		}
	}
	return n
}

func decodeJSONStream(dec *json.Decoder, raw []byte) error {
	var v any
	for i := 0; i < len(raw); i++ {
		if raw[i] == '{' {
			if err := dec.Decode(&v); err != nil {
				return err
			}
		}
	}
	return nil
}
`
	res, err := scanSource("internal/sample/vetted_green.go", []byte(greenSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan vetted green source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations for versioned/chained/decoder vetted parsers, got %v", res.violations)
	}

	// Control: removing yaml.Unmarshal from the same function MUST trigger Rule 3.
	redSrc := `package sample

func parseYAMLConfig(raw []byte) (map[string]any, error) {
	out := make(map[string]any)
	for i := 0; i < len(raw); i++ {
		if raw[i] == ':' {
			out["k"] = string(raw[i+1:])
		}
	}
	return out, nil
}
`
	redRes, err := scanSource("internal/sample/yaml_red.go", []byte(redSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan yaml red control: %v", err)
	}
	if len(redRes.violations) != 1 || redRes.violations[0].Rule != ruleUnannotatedHandRolled {
		t.Fatalf("expected 1 %s violation on yaml red control, got %v", ruleUnannotatedHandRolled, redRes.violations)
	}
}

func TestIfElseAndRangeEnvScoping(t *testing.T) {
	// Green: if-init shadows outer var; else mutates init-scoped var, which must NOT leak to outer scope.
	greenIfInitShadow := `package sample

import "os/exec"

func runSafe(cond bool, compute func() string) {
	sub := "status"
	if sub := compute(); cond {
		_ = sub
	} else {
		sub = "cat-file"
		_ = sub
	}
	_ = exec.Command("git", sub)
}
`
	res, err := scanSource("internal/sample/if_init_shadow.go", []byte(greenIfInitShadow), scanOptions{})
	if err != nil {
		t.Fatalf("scan if-init shadow source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations when else mutates if-init shadowed var, got %v", res.violations)
	}

	// Red: if-init mutates outer var (no :=); else branch MUST see the mutated plumbing subcommand.
	redIfInitMutate := `package sample

import "os/exec"

func runLeakyElse(cond bool) {
	sub := "status"
	if sub = "cat-file"; cond {
		_ = sub
	} else {
		_ = exec.Command("git", sub)
	}
}
`
	res, err = scanSource("internal/sample/if_init_mutate.go", []byte(redIfInitMutate), scanOptions{})
	if err != nil {
		t.Fatalf("scan if-init mutate source: %v", err)
	}
	if len(res.violations) != 1 || res.violations[0].Rule != ruleGitPlumbingCLI {
		t.Fatalf("expected 1 %s violation when if-init mutates outer var used in else, got %v", ruleGitPlumbingCLI, res.violations)
	}

	// Green: range-defined loop variable shadows outer var and must NOT leak mutations to outer scope.
	greenRangeShadow := `package sample

import "os/exec"

func runRangeSafe(items []string) {
	sub := "status"
	for _, sub := range items {
		sub = "cat-file"
		_ = sub
	}
	_ = exec.Command("git", sub)
}
`
	res, err = scanSource("internal/sample/range_shadow.go", []byte(greenRangeShadow), scanOptions{})
	if err != nil {
		t.Fatalf("scan range shadow source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations when range-defined var shadows outer var, got %v", res.violations)
	}
}

func TestPredicateAndConstructorOnlyDoNotExemptRule3(t *testing.T) {
	// Red: calling json.Valid or json.NewDecoder without consuming Decode/Token must NOT exempt Rule 3.
	redSrc := `package sample

import (
	"bytes"
	"encoding/json"
)

func parseJSONWithValidOnly(raw []byte) int {
	if !json.Valid(raw) {
		return 0
	}
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == ':' {
			n++
		}
	}
	return n
}

func parseJSONWithConstructorOnly(raw []byte) int {
	_ = json.NewDecoder(bytes.NewReader(raw))
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == ':' {
			n++
		}
	}
	return n
}
`
	res, err := scanSource("internal/sample/predicate_ctor_red.go", []byte(redSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan predicate/constructor red source: %v", err)
	}
	if len(res.violations) != 2 {
		t.Fatalf("expected 2 %s violations for Valid-only and NewDecoder-only funcs, got %v", ruleUnannotatedHandRolled, res.violations)
	}

	// Green: genuine constructor + consuming Decode call MUST be exempted.
	greenSrc := `package sample

import (
	"bytes"
	"encoding/json"
)

func parseJSONWithDecoder(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var out any
	for i := 0; i < len(raw); i++ {
		if raw[i] == '{' {
			if err := dec.Decode(&out); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
`
	res, err = scanSource("internal/sample/decoder_green.go", []byte(greenSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan decoder green source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations for genuine json.NewDecoder + Decode usage, got %v", res.violations)
	}
}

func TestIndexAndSelectorAssignedParserClosures(t *testing.T) {
	redSrc := `package sample

type holder struct {
	parseJSON func([]byte) bool
}

func registerParsers(parsers map[string]func([]byte) bool, h *holder) {
	parsers["json"] = func(raw []byte) bool {
		for i := 0; i < len(raw); i++ {
			if raw[i] == ':' {
				return true
			}
		}
		return false
	}
	h.parseJSON = func(raw []byte) bool {
		for i := 0; i < len(raw); i++ {
			if raw[i] == '{' {
				return true
			}
		}
		return false
	}
}
`
	res, err := scanSource("internal/sample/index_selector_closures.go", []byte(redSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan index/selector closures source: %v", err)
	}
	if len(res.violations) != 2 {
		t.Fatalf("expected 2 %s violations for index and selector assigned parser closures, got %v", ruleUnannotatedHandRolled, res.violations)
	}
}

func TestSprintfSelectorAndParallelAssignRule1(t *testing.T) {
	// Red 1: fmt.Sprintf with format verbs constructing a banned git plumbing subcommand.
	sprintfRed := `package sample

import (
	"fmt"
	"os/exec"
)

func runSprintf() {
	sub1 := fmt.Sprintf("%s-%s", "cat", "file")
	_ = exec.Command("git", sub1)
	sub2 := fmt.Sprintf("%s-%s", "ls", "tree")
	_ = exec.Command("git", sub2)
}
`
	res, err := scanSource("internal/sample/sprintf_red.go", []byte(sprintfRed), scanOptions{})
	if err != nil {
		t.Fatalf("scan sprintf red source: %v", err)
	}
	if len(res.violations) != 2 {
		t.Fatalf("expected 2 %s violations for fmt.Sprintf plumbing calls, got %v", ruleGitPlumbingCLI, res.violations)
	}

	// Red 2: selector assignment storing banned plumbing subcommand.
	selectorRed := `package sample

import "os/exec"

type gitCfg struct {
	cmd string
}

func runSelector(cfg *gitCfg) {
	cfg.cmd = "cat-file"
	_ = exec.Command("git", cfg.cmd)
}
`
	res, err = scanSource("internal/sample/selector_red.go", []byte(selectorRed), scanOptions{})
	if err != nil {
		t.Fatalf("scan selector red source: %v", err)
	}
	if len(res.violations) != 1 || res.violations[0].Rule != ruleGitPlumbingCLI {
		t.Fatalf("expected 1 %s violation for selector-assigned plumbing cmd, got %v", ruleGitPlumbingCLI, res.violations)
	}

	// Red 3: parallel assignment evaluates all RHS before mutating LHS.
	parallelRed := `package sample

import "os/exec"

func runParallel() {
	sub := "cat-file"
	sub, other := "status", sub
	_ = sub
	_ = exec.Command("git", other)
}
`
	res, err = scanSource("internal/sample/parallel_red.go", []byte(parallelRed), scanOptions{})
	if err != nil {
		t.Fatalf("scan parallel assign red source: %v", err)
	}
	if len(res.violations) != 1 || res.violations[0].Rule != ruleGitPlumbingCLI {
		t.Fatalf("expected 1 %s violation for parallel-assigned plumbing cmd, got %v", ruleGitPlumbingCLI, res.violations)
	}
}

func TestAnnotatedCompositeAndCallArgClosures(t *testing.T) {
	// Green: //Why: hand-rolled immediately preceding a composite-literal or call-argument
	// parser closure MUST be attributed to that closure (no false positive).
	greenSrc := `package sample

func wrap(fn func([]byte) bool) func([]byte) bool { return fn }

func registerAnnotated() {
	parsers := map[string]func([]byte) bool{
		//Why: hand-rolled single-pass probe for streaming prefix detection
		"json": func(raw []byte) bool {
			for i := 0; i < len(raw); i++ {
				if raw[i] == ':' {
					return true
				}
			}
			return false
		},
	}
	parseJSON := wrap(
		//Why: hand-rolled single-pass probe for callback framing
		func(raw []byte) bool {
			for i := 0; i < len(raw); i++ {
				if raw[i] == '{' {
					return true
				}
			}
			return false
		},
	)
	_ = parsers
	_ = parseJSON
}
`
	res, err := scanSource("internal/sample/annotated_closures_green.go", []byte(greenSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan annotated closures green source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations for //Why: hand-rolled composite/call-arg closures, got %v", res.violations)
	}
}

func TestMultiReturnParamShadowAndStrictWhyComment(t *testing.T) {
	// Green 1: multi-return short declaration inside if shadows outer var so inner mutation does not leak.
	multiReturnGreen := `package sample

import "os/exec"

func pair() (error, string) { return nil, "" }

func runMultiReturn(cond bool) {
	sub := "status"
	if cond {
		err, sub := pair()
		_ = err
		sub = "cat-file"
		_ = sub
	}
	_ = exec.Command("git", sub)
}
`
	res, err := scanSource("internal/sample/multi_return_shadow.go", []byte(multiReturnGreen), scanOptions{})
	if err != nil {
		t.Fatalf("scan multi-return shadow source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations when multi-return := shadows outer var, got %v", res.violations)
	}

	// Green 2: function parameter shadowing package const and closure parameter shadowing outer banned var.
	paramShadowGreen := `package sample

import "os/exec"

const prefix = "ls-"

func runParamShadow(prefix string) {
	_ = exec.Command("git", prefix+"files")
}

func runClosureParamShadow() {
	sub := "cat-file"
	fn := func(sub string) {
		_ = exec.Command("git", sub)
	}
	_ = sub
	_ = fn
}
`
	res, err = scanSource("internal/sample/param_shadow.go", []byte(paramShadowGreen), scanOptions{})
	if err != nil {
		t.Fatalf("scan param shadow source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations when func/closure params shadow const/outer var, got %v", res.violations)
	}

	// Red 3: "//Why: do not use hand-rolled..." must NOT exempt Rule 3.
	negWhyRed := `package sample

//Why: do not use hand-rolled parsing here
func parseJSONNegativeWhy(raw []byte) int {
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == ':' {
			n++
		}
	}
	return n
}
`
	res, err = scanSource("internal/sample/neg_why_red.go", []byte(negWhyRed), scanOptions{})
	if err != nil {
		t.Fatalf("scan negative why source: %v", err)
	}
	if len(res.violations) != 1 || res.violations[0].Rule != ruleUnannotatedHandRolled {
		t.Fatalf("expected 1 %s violation when //Why: comment does not start with hand-rolled, got %v", ruleUnannotatedHandRolled, res.violations)
	}
}

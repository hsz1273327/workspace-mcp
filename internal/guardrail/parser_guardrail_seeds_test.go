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

	greenSrc := `package sample

import (
	"bytes"
	"encoding/json"
)

func decodeJSONEventTypePrefix(line []byte) string {
	dec := json.NewDecoder(bytes.NewReader(line))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if s, ok := tok.(string); ok {
			return s
		}
	}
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
	return len(files), nil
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

	greenSrc := `package sample

import (
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
)

func listTreeBlobs(repo *git.Repository, hash plumbing.Hash) (int, error) {
	c, err := repo.CommitObject(hash)
	if err != nil {
		return 0, err
	}
	tree, err := c.Tree()
	if err != nil {
		return 0, err
	}
	return len(tree.Entries), nil
}
`
	greenRes, err := scanSource("internal/sample/git_plumbing_green.go", []byte(greenSrc), scanOptions{})
	if err != nil {
		t.Fatalf("scan #284 green seed: %v", err)
	}
	if len(greenRes.violations) != 0 {
		t.Fatalf("expected 0 violations for #284 Green seed, got %v", greenRes.violations)
	}
}

func TestGuardrailBypassResistance(t *testing.T) {
	t.Run("git plumbing package const, concatenation, and indirection", func(t *testing.T) {
		src := `package sample

import "os/exec"

const pkgSubcmd = "cat-file"

func sneakyPlumbing() {
	sub := "ls-" + "files"
	_ = exec.Command("git", sub)
	_ = []any{"ls-" + "tree"}
	_ = exec.Command("git", pkgSubcmd)
}
`
		res, err := scanSource("internal/sample/sneaky_git.go", []byte(src), scanOptions{})
		if err != nil {
			t.Fatalf("scan sneaky git: %v", err)
		}
		if len(res.violations) < 3 {
			t.Fatalf("expected >= 3 %s violations for const/concat/indirection bypasses, got %d: %v", ruleGitPlumbingCLI, len(res.violations), res.violations)
		}
	})

	t.Run("unrelated vetted package call json.Marshal does not exempt hand-rolled parser", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString(`package sample

import "encoding/json"

//Why: hand-rolled cannot bypass oversized byte state machine even when calling json.Marshal.
func scanCustomJSON(raw []byte) []byte {
	_, _ = json.Marshal(len(raw))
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

		res, err := scanSource("internal/sample/marshal_bypass.go", []byte(sb.String()), scanOptions{})
		if err != nil {
			t.Fatalf("scan marshal bypass: %v", err)
		}
		var gotStateMachine int
		for _, v := range res.violations {
			if v.Rule == ruleOversizedByteStateMachine {
				gotStateMachine++
			}
		}
		if gotStateMachine != 1 {
			t.Fatalf("expected 1 %s violation when only json.Marshal is called, got %v", ruleOversizedByteStateMachine, res.violations)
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

func TestAllowlistMatchingAndStaleDetection(t *testing.T) {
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
		gitAllowlist: map[allowKey]string{
			allowedGit: "reviewed",
			staleGit:   "stale",
		},
		stateMachineAllowlist: map[allowKey]string{
			allowedState: "reviewed",
			staleState:   "stale",
		},
	}
	res, err := scanSource(allowedGit.File, []byte(sb.String()), opts)
	if err != nil {
		t.Fatalf("scan allowed source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations when allowlisted, got %v", res.violations)
	}
	if !res.matchedGitAllow[allowedGit] || res.matchedGitAllow[staleGit] {
		t.Errorf("unexpected git allowlist match map: %v", res.matchedGitAllow)
	}
	if !res.matchedStateAllow[allowedState] || res.matchedStateAllow[staleState] {
		t.Errorf("unexpected state-machine allowlist match map: %v", res.matchedStateAllow)
	}
}

func TestVersionedVettedImportRecognition(t *testing.T) {
	src := `package sample

import "gopkg.in/yaml.v3"

func parseYAMLConfig(raw []byte) (map[string]any, error) {
	out := make(map[string]any)
	for i := 0; i < 1; i++ {
		if err := yaml.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}
`
	res, err := scanSource("internal/sample/yaml_green.go", []byte(src), scanOptions{})
	if err != nil {
		t.Fatalf("scan yaml green source: %v", err)
	}
	if len(res.violations) != 0 {
		t.Fatalf("expected 0 violations for versioned vetted import gopkg.in/yaml.v3, got %v", res.violations)
	}
}

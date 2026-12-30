package subagent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
)

const (
	// minMovedBlockLines sets the minimum substantive line count for exact-move matching
	// so trivial boilerplate (e.g. closing braces or `if err != nil { return err }`) does
	// not trigger false relocation pairings.
	minMovedBlockLines = 5

	// maxMovedAnalysisBytes caps diff-patch size for moved-block post-processing.
	// Oversized diffs fail open to standard full review rather than spending unbounded CPU/memory.
	maxMovedAnalysisBytes = 512 * 1024

	// maxSecondaryDiffSymbols and maxSymbolDiffLines bound the O(n*m) LCS secondary diff
	// on moved-and-modified Go symbols.
	maxSecondaryDiffSymbols = 32
	maxSymbolDiffLines      = 250
	secondaryDiffContext    = 2
)

type diffLineRun struct {
	File      string
	StartLine int64
	EndLine   int64
	Lines     []string
	NonEmpty  int
	NormHash  string
}

type movedBlockMatch struct {
	FromFile    string
	FromStart   int64
	FromEnd     int64
	ToFile      string
	ToStart     int64
	ToEnd       int64
	LineCount   int
	SamePackage bool
}

type goSymbolSnippet struct {
	File      string
	PkgDir    string
	Key       string
	StartLine int64
	EndLine   int64
	Lines     []string
	NormText  string
}

type goSymbolSecondaryDiff struct {
	Key       string
	FromFile  string
	FromStart int64
	ToFile    string
	ToStart   int64
	Patch     string
}

type movedBlockReport struct {
	ExactMoves    []movedBlockMatch
	GoSymbolDiffs []goSymbolSecondaryDiff
}

func (r movedBlockReport) empty() bool {
	return len(r.ExactMoves) == 0 && len(r.GoSymbolDiffs) == 0
}

// analyzeDiffMovedBlocks performs post-processing on a standard unified diff patch:
//  1. Language-agnostic normalized-hash pairing of contiguous deleted/added blocks across files.
//  2. Same-package Go symbol-level secondary diff (via stdlib go/parser + go/ast) for moved+modified
//     top-level func/type declarations.
//
// Why: Splitting oversized files in the same package turns existing unchanged code into large `+`
// blocks in standard git diff. Keeping this strictly in diff post-processing leaves the unified
// diff protocol intact and fails open to full review on parse errors or size-limit hits.
func analyzeDiffMovedBlocks(patch string) movedBlockReport {
	if len(patch) == 0 || len(patch) > maxMovedAnalysisBytes {
		return movedBlockReport{}
	}
	files, _, err := gitdiff.Parse(strings.NewReader(patch))
	if err != nil || len(files) == 0 {
		return movedBlockReport{}
	}
	delRuns, addRuns := extractDiffLineRuns(files)
	exactMoves, matchedDel, matchedAdd := pairExactMovedBlocks(delRuns, addRuns)
	goDiffs := pairGoSymbolSecondaryDiffs(delRuns, addRuns, matchedDel, matchedAdd)
	return movedBlockReport{
		ExactMoves:    exactMoves,
		GoSymbolDiffs: goDiffs,
	}
}

func extractDiffLineRuns(files []*gitdiff.File) (delRuns, addRuns []diffLineRun) {
	for _, f := range files {
		oldName := f.OldName
		newName := f.NewName
		if oldName == "/dev/null" {
			oldName = ""
		}
		if newName == "/dev/null" {
			newName = ""
		}
		for _, frag := range f.TextFragments {
			oldLine := frag.OldPosition
			newLine := frag.NewPosition
			var curDel, curAdd *diffLineRun

			flushDel := func() {
				if curDel != nil && len(curDel.Lines) > 0 {
					finalizeRun(curDel)
					delRuns = append(delRuns, *curDel)
				}
				curDel = nil
			}
			flushAdd := func() {
				if curAdd != nil && len(curAdd.Lines) > 0 {
					finalizeRun(curAdd)
					addRuns = append(addRuns, *curAdd)
				}
				curAdd = nil
			}

			for _, ln := range frag.Lines {
				text := strings.TrimRight(ln.Line, "\r\n")
				switch ln.Op {
				case gitdiff.OpDelete:
					if oldName != "" {
						if curDel == nil {
							curDel = &diffLineRun{File: oldName, StartLine: oldLine}
						}
						curDel.Lines = append(curDel.Lines, text)
						curDel.EndLine = oldLine
						if strings.TrimSpace(text) != "" {
							curDel.NonEmpty++
						}
					}
					oldLine++
				case gitdiff.OpAdd:
					if newName != "" {
						if curAdd == nil {
							curAdd = &diffLineRun{File: newName, StartLine: newLine}
						}
						curAdd.Lines = append(curAdd.Lines, text)
						curAdd.EndLine = newLine
						if strings.TrimSpace(text) != "" {
							curAdd.NonEmpty++
						}
					}
					newLine++
				case gitdiff.OpContext:
					flushDel()
					flushAdd()
					oldLine++
					newLine++
				}
			}
			flushDel()
			flushAdd()
		}
	}
	return delRuns, addRuns
}

func finalizeRun(r *diffLineRun) {
	norm := normalizeLinesForHash(r.Lines)
	sum := sha256.Sum256([]byte(norm))
	r.NormHash = hex.EncodeToString(sum[:])
}

func normalizeLinesForHash(lines []string) string {
	var b strings.Builder
	for i, ln := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(strings.TrimSpace(ln))
	}
	return b.String()
}

func pairExactMovedBlocks(delRuns, addRuns []diffLineRun) ([]movedBlockMatch, map[int]bool, map[int]bool) {
	matchedDel := make(map[int]bool)
	matchedAdd := make(map[int]bool)
	addByHash := make(map[string][]int)
	for j, a := range addRuns {
		if a.NonEmpty >= minMovedBlockLines {
			addByHash[a.NormHash] = append(addByHash[a.NormHash], j)
		}
	}

	var matches []movedBlockMatch
	runPass := func(samePkgOnly bool) {
		for i, d := range delRuns {
			if matchedDel[i] || d.NonEmpty < minMovedBlockLines {
				continue
			}
			candidates := addByHash[d.NormHash]
			for _, j := range candidates {
				if matchedAdd[j] {
					continue
				}
				a := addRuns[j]
				if d.File == a.File {
					continue
				}
				samePkg := path.Dir(d.File) == path.Dir(a.File)
				if samePkgOnly && !samePkg {
					continue
				}
				matchedDel[i] = true
				matchedAdd[j] = true
				matches = append(matches, movedBlockMatch{
					FromFile:    d.File,
					FromStart:   d.StartLine,
					FromEnd:     d.EndLine,
					ToFile:      a.File,
					ToStart:     a.StartLine,
					ToEnd:       a.EndLine,
					LineCount:   len(d.Lines),
					SamePackage: samePkg,
				})
				break
			}
		}
	}
	//Why: Prefer same-package pairings before cross-package pairings so file splits
	// inside the same package are not accidentally paired with an unrelated package copy.
	runPass(true)
	runPass(false)

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].FromFile != matches[j].FromFile {
			return matches[i].FromFile < matches[j].FromFile
		}
		if matches[i].FromStart != matches[j].FromStart {
			return matches[i].FromStart < matches[j].FromStart
		}
		if matches[i].ToFile != matches[j].ToFile {
			return matches[i].ToFile < matches[j].ToFile
		}
		return matches[i].ToStart < matches[j].ToStart
	})
	return matches, matchedDel, matchedAdd
}

func pairGoSymbolSecondaryDiffs(delRuns, addRuns []diffLineRun, matchedDel, matchedAdd map[int]bool) []goSymbolSecondaryDiff {
	delSyms := make(map[string][]goSymbolSnippet)
	for i, d := range delRuns {
		if matchedDel[i] || !strings.HasSuffix(d.File, ".go") {
			continue
		}
		for _, sym := range parseGoSymbolsFromRun(d) {
			key := sym.PkgDir + "\x00" + sym.Key
			delSyms[key] = append(delSyms[key], sym)
		}
	}
	addSyms := make(map[string][]goSymbolSnippet)
	for j, a := range addRuns {
		if matchedAdd[j] || !strings.HasSuffix(a.File, ".go") {
			continue
		}
		for _, sym := range parseGoSymbolsFromRun(a) {
			key := sym.PkgDir + "\x00" + sym.Key
			addSyms[key] = append(addSyms[key], sym)
		}
	}

	var keys []string
	for k := range delSyms {
		if len(addSyms[k]) > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	var out []goSymbolSecondaryDiff
	for _, k := range keys {
		if len(out) >= maxSecondaryDiffSymbols {
			break
		}
		ds := delSyms[k]
		as := addSyms[k]
		usedAdd := make(map[int]bool)
		for _, d := range ds {
			if len(out) >= maxSecondaryDiffSymbols {
				break
			}
			for j, a := range as {
				if usedAdd[j] || d.File == a.File {
					continue
				}
				if d.NormText == a.NormText {
					usedAdd[j] = true
					break
				}
				if len(d.Lines) > maxSymbolDiffLines || len(a.Lines) > maxSymbolDiffLines {
					continue
				}
				diffText := computeCompactLineDiff(d.Lines, a.Lines, secondaryDiffContext)
				if diffText == "" {
					continue
				}
				usedAdd[j] = true
				out = append(out, goSymbolSecondaryDiff{
					Key:       d.Key,
					FromFile:  d.File,
					FromStart: d.StartLine,
					ToFile:    a.File,
					ToStart:   a.StartLine,
					Patch:     diffText,
				})
				break
			}
		}
	}
	return out
}

func parseGoSymbolsFromRun(run diffLineRun) []goSymbolSnippet {
	raw := strings.Join(run.Lines, "\n")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	src := raw
	lineOffset := int64(0)
	if !hasPackageClause(run.Lines) {
		src = "package _review_moved\n" + raw
		lineOffset = 1
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, run.File, src, parser.ParseComments)
	if err != nil {
		return nil
	}
	srcLines := strings.Split(src, "\n")
	pkgDir := path.Dir(run.File)
	var syms []goSymbolSnippet
	extract := func(key string, startPos, endPos token.Pos) {
		start := fset.Position(startPos).Line
		end := fset.Position(endPos).Line
		if start < 1 || end < start || end > len(srcLines) {
			return
		}
		lines := append([]string(nil), srcLines[start-1:end]...)
		syms = append(syms, goSymbolSnippet{
			File:      run.File,
			PkgDir:    pkgDir,
			Key:       key,
			StartLine: run.StartLine + int64(start-1) - lineOffset,
			EndLine:   run.StartLine + int64(end-1) - lineOffset,
			Lines:     lines,
			NormText:  normalizeLinesForHash(lines),
		})
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name == nil {
				continue
			}
			key := "func " + d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				key = "func (" + formatRecvType(d.Recv.List[0].Type) + ")." + d.Name.Name
			}
			extract(key, d.Pos(), d.End())
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name == nil {
					continue
				}
				extract("type "+ts.Name.Name, ts.Pos(), ts.End())
			}
		}
	}
	return syms
}

func hasPackageClause(lines []string) bool {
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") {
			continue
		}
		return strings.HasPrefix(t, "package ")
	}
	return false
}

func formatRecvType(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return "*" + formatRecvType(e.X)
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return formatRecvType(e.X)
	case *ast.IndexListExpr:
		return formatRecvType(e.X)
	default:
		return "_"
	}
}

type diffOp struct {
	kind byte // ' ', '-', '+'
	text string
}

func computeCompactLineDiff(oldLines, newLines []string, ctxLines int) string {
	ops := buildLCSLineOps(oldLines, newLines)
	return formatCompactDiffOps(ops, ctxLines)
}

func buildLCSLineOps(oldLines, newLines []string) []diffOp {
	n, m := len(oldLines), len(newLines)
	// Standard LCS DP table (strictly bounded by maxSymbolDiffLines x maxSymbolDiffLines).
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if strings.TrimSpace(oldLines[i]) == strings.TrimSpace(newLines[j]) {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var ops []diffOp
	i, j := 0, 0
	for i < n && j < m {
		if strings.TrimSpace(oldLines[i]) == strings.TrimSpace(newLines[j]) {
			ops = append(ops, diffOp{kind: ' ', text: newLines[j]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{kind: '-', text: oldLines[i]})
			i++
		} else {
			ops = append(ops, diffOp{kind: '+', text: newLines[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, diffOp{kind: '-', text: oldLines[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, diffOp{kind: '+', text: newLines[j]})
	}
	return ops
}

func formatCompactDiffOps(ops []diffOp, ctxLines int) string {
	keep := make([]bool, len(ops))
	hasChange := false
	for idx, op := range ops {
		if op.kind == ' ' {
			continue
		}
		hasChange = true
		lo := max(0, idx-ctxLines)
		hi := min(len(ops)-1, idx+ctxLines)
		for k := lo; k <= hi; k++ {
			keep[k] = true
		}
	}
	if !hasChange {
		return ""
	}
	var b strings.Builder
	skipped := 0
	flushSkipped := func() {
		if skipped > 0 {
			fmt.Fprintf(&b, "  ... (%d unchanged moved lines)\n", skipped)
			skipped = 0
		}
	}
	for idx, op := range ops {
		if !keep[idx] {
			skipped++
			continue
		}
		flushSkipped()
		b.WriteByte(op.kind)
		b.WriteString(op.text)
		b.WriteByte('\n')
	}
	flushSkipped()
	return strings.TrimRight(b.String(), "\n")
}

func formatMovedBlockSections(report movedBlockReport) string {
	if report.empty() {
		return ""
	}
	var b strings.Builder
	if len(report.ExactMoves) > 0 {
		b.WriteString("\n## Relocated / Unchanged Code Blocks\n")
		for _, m := range report.ExactMoves {
			scope := "same-package exact move — unchanged; do not treat as new surface unless call sites or boundaries changed"
			if !m.SamePackage {
				scope = "CROSS-PACKAGE MOVE — FULL REVIEW REQUIRED (export/boundary change possible)"
			}
			fmt.Fprintf(&b, "- `%s:%d-%d` -> `%s:%d-%d` (%d lines): %s\n",
				m.FromFile, m.FromStart, m.FromEnd,
				m.ToFile, m.ToStart, m.ToEnd,
				m.LineCount, scope,
			)
		}
	}
	if len(report.GoSymbolDiffs) > 0 {
		b.WriteString("\n## Go Symbol-Level Secondary Diffs (Moved + Modified — FULL REVIEW REQUIRED)\n")
		for _, s := range report.GoSymbolDiffs {
			fence := markdownCodeFence(s.Patch)
			fmt.Fprintf(&b, "\n### `%s` (`%s:%d` -> `%s:%d`)\n%sdiff\n%s\n%s\n",
				s.Key, s.FromFile, s.FromStart, s.ToFile, s.ToStart,
				fence, s.Patch, fence,
			)
		}
	}
	return b.String()
}

package subagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// minMovedBlockLines sets the minimum substantive line count for exact-move matching
	// so trivial boilerplate (e.g. closing braces or `if err != nil { return err }`) does
	// not trigger false relocation pairings.
	minMovedBlockLines = 5

	// maxMovedAnalysisBytes caps diff-patch size for moved-block post-processing.
	// Oversized diffs fail open to standard full review rather than spending unbounded CPU/memory.
	maxMovedAnalysisBytes = 512 * 1024

	// maxExactMoveMatches and maxMovedSectionsBytes bound the rendered moved-block metadata
	// so crafted or large diffs cannot bypass review_max_diff_bytes and bloat review prompts.
	maxExactMoveMatches   = 64
	maxMovedSectionsBytes = 32 * 1024

	// maxSecondaryDiffSymbols and maxSymbolDiffLines bound the O(n*m) LCS secondary diff
	// on moved-and-modified Go symbols.
	maxSecondaryDiffSymbols = 32
	maxSymbolDiffLines      = 250
	secondaryDiffContext    = 2
)

type diffLineRun struct {
	File      string
	PkgName   string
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
	IsGo        bool
}

type goSymbolSnippet struct {
	File      string
	PkgDir    string
	PkgName   string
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
//  1. Language-agnostic exact-move pairing of contiguous deleted/added blocks across files.
//  2. Same-package Go symbol-level secondary diff (via stdlib go/parser + go/ast) for moved+modified
//     top-level func/type declarations.
//
// workDir is optional; when provided, Go package clauses for files whose diff hunks do not
// include line 1 are resolved safely via parser.PackageClauseOnly inside workDir.
//
// Why: Splitting oversized files in the same package turns existing unchanged code into large `+`
// blocks in standard git diff. Keeping this strictly in diff post-processing leaves the unified
// diff protocol intact and fails open to full review on parse errors or size-limit hits.
func analyzeDiffMovedBlocks(patch string, workDir string) movedBlockReport {
	if len(patch) == 0 || len(patch) > maxMovedAnalysisBytes {
		return movedBlockReport{}
	}
	files, _, err := gitdiff.Parse(strings.NewReader(patch))
	if err != nil || len(files) == 0 {
		return movedBlockReport{}
	}
	pkgResolver := newGoPackageResolver(workDir)
	delRuns, addRuns := extractDiffLineRuns(files, pkgResolver)
	exactMoves, matchedDel, matchedAdd := pairExactMovedBlocks(delRuns, addRuns)
	goDiffs := pairGoSymbolSecondaryDiffs(delRuns, addRuns, matchedDel, matchedAdd)
	return movedBlockReport{
		ExactMoves:    exactMoves,
		GoSymbolDiffs: goDiffs,
	}
}

type goPackageEntry struct {
	name    string
	endLine int
}

type goPackageResolver struct {
	workDir string
	cache   map[string]goPackageEntry
}

func newGoPackageResolver(workDir string) *goPackageResolver {
	return &goPackageResolver{
		workDir: strings.TrimSpace(workDir),
		cache:   make(map[string]goPackageEntry),
	}
}

func (r *goPackageResolver) resolve(relPath string, diffFile *gitdiff.File, forNew bool) string {
	if !strings.HasSuffix(relPath, ".go") {
		return ""
	}
	if pkg := extractGoPackageFromDiffFile(diffFile, forNew); pkg != "" {
		return pkg
	}
	if r == nil || r.workDir == "" {
		return ""
	}
	//Why: workDir holds the head/worktree checkout, not the base tree. For the old side
	// (forNew=false), only reuse the head package clause when the file path is unchanged
	// and no diff edit touches any line at or before the head package clause's end line;
	// otherwise fail safe to unknown ("") so package renames (e.g. foo -> foo_test) are
	// never misclassified as same-package moves.
	if !forNew && (diffFile == nil || diffFile.OldName != diffFile.NewName || diffFile.OldName != relPath) {
		return ""
	}
	entry, ok := r.cache[relPath]
	if !ok {
		entry = parseGoPackageClauseFromWorkDir(r.workDir, relPath)
		r.cache[relPath] = entry
	}
	if entry.name == "" {
		return ""
	}
	if !forNew && diffTouchesAtOrBeforeNewLine(diffFile, entry.endLine) {
		return ""
	}
	return entry.name
}

func extractGoPackageFromDiffFile(f *gitdiff.File, forNew bool) string {
	if f == nil || len(f.TextFragments) == 0 {
		return ""
	}
	//Why: Only parse a leading hunk starting at line 1 of the target side; mid-file hunks
	// can contain raw string literals or comments starting with "package ".
	first := f.TextFragments[0]
	if forNew {
		if first.NewPosition != 1 {
			return ""
		}
	} else if first.OldPosition != 1 {
		return ""
	}
	var lines []string
	for _, ln := range first.Lines {
		if ln.Op == gitdiff.OpContext || (forNew && ln.Op == gitdiff.OpAdd) || (!forNew && ln.Op == gitdiff.OpDelete) {
			lines = append(lines, strings.TrimRight(ln.Line, "\r\n"))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return parseGoPackageClause(strings.Join(lines, "\n"))
}

func parseGoPackageClause(src string) string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.PackageClauseOnly)
	if err != nil || file == nil || file.Name == nil {
		return ""
	}
	return file.Name.Name
}

func diffTouchesAtOrBeforeNewLine(f *gitdiff.File, targetNewLine int) bool {
	if f == nil || targetNewLine <= 0 {
		return true
	}
	for _, frag := range f.TextFragments {
		newLine := int(frag.NewPosition)
		for _, ln := range frag.Lines {
			switch ln.Op {
			case gitdiff.OpContext:
				newLine++
			case gitdiff.OpAdd:
				if newLine <= targetNewLine {
					return true
				}
				newLine++
			case gitdiff.OpDelete:
				if newLine <= targetNewLine {
					return true
				}
			}
		}
	}
	return false
}

func parseGoPackageClauseFromWorkDir(workDir, relPath string) goPackageEntry {
	cleaned := filepath.Clean(filepath.FromSlash(relPath))
	if !filepath.IsLocal(cleaned) {
		return goPackageEntry{}
	}
	root, err := security.OpenSafeOSRoot(workDir)
	if err != nil {
		return goPackageEntry{}
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(cleaned)
	if err != nil || len(data) == 0 {
		return goPackageEntry{}
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, cleaned, data, parser.PackageClauseOnly)
	if err != nil || file == nil || file.Name == nil {
		return goPackageEntry{}
	}
	return goPackageEntry{
		name:    file.Name.Name,
		endLine: fset.Position(file.Name.End()).Line,
	}
}

func extractDiffLineRuns(files []*gitdiff.File, pkgResolver *goPackageResolver) (delRuns, addRuns []diffLineRun) {
	for _, f := range files {
		oldName := f.OldName
		newName := f.NewName
		if oldName == "/dev/null" {
			oldName = ""
		}
		if newName == "/dev/null" {
			newName = ""
		}
		//Why: Under `git diff -C`, copy entries diff the new copy against its unchanged source;
		// OpDelete lines represent source lines absent from the copy, NOT deletions from OldName.
		// Suppress delete-run attribution on copy entries so unchanged source files are never
		// falsely reported as relocation origins.
		allowDelete := oldName != "" && !f.IsCopy
		oldPkg := ""
		if allowDelete {
			oldPkg = pkgResolver.resolve(oldName, f, false)
		}
		newPkg := ""
		if newName != "" {
			newPkg = pkgResolver.resolve(newName, f, true)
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
					if allowDelete {
						if curDel == nil {
							curDel = &diffLineRun{File: oldName, PkgName: oldPkg, StartLine: oldLine}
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
							curAdd = &diffLineRun{File: newName, PkgName: newPkg, StartLine: newLine}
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
	norm := normalizeBlockForHash(r.File, r.Lines)
	sum := sha256.Sum256([]byte(norm))
	r.NormHash = hex.EncodeToString(sum[:])
}

// normalizeBlockForHash canonicalizes a code block for exact-move hashing without
// discarding semantically meaningful whitespace.
// Why: For YAML/Python/Makefile/Markdown, leading/trailing whitespace changes semantics,
// so non-Go files use exact CRLF-normalized lines. For Go files, stdlib go/format.Source
// normalizes indentation while preserving raw string literal contents verbatim; on parse
// failure (partial snippet), it falls back to exact lines so no semantic change is hidden.
func normalizeBlockForHash(file string, lines []string) string {
	exact := strings.Join(lines, "\n")
	if !strings.HasSuffix(file, ".go") {
		return exact
	}
	if hasPackageClause(lines) {
		if formatted, err := format.Source([]byte(exact)); err == nil {
			return strings.TrimRight(string(formatted), "\n")
		}
		return exact
	}
	const syntheticHeader = "package _review_moved\n"
	if formatted, err := format.Source([]byte(syntheticHeader + exact)); err == nil {
		trimmed := bytes.TrimPrefix(formatted, []byte(syntheticHeader))
		return strings.TrimRight(string(trimmed), "\n")
	}
	return exact
}

func isSameGoPackage(d, a diffLineRun) (samePkg, isGo bool) {
	dGo := strings.HasSuffix(d.File, ".go")
	aGo := strings.HasSuffix(a.File, ".go")
	if dGo || aGo {
		//Why: Go allows distinct packages (`foo` vs `foo_test`) in the same directory.
		// Require verified, matching Go package names on both sides; unknown package identity
		// fails safe to non-exempt (SamePackage=false).
		same := dGo && aGo && path.Dir(d.File) == path.Dir(a.File) &&
			d.PkgName != "" && a.PkgName != "" && d.PkgName == a.PkgName
		return same, true
	}
	return path.Dir(d.File) == path.Dir(a.File), false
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
				samePkg, isGo := isSameGoPackage(d, a)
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
					IsGo:        isGo,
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
		if matchedDel[i] || !strings.HasSuffix(d.File, ".go") || d.PkgName == "" {
			continue
		}
		for _, sym := range parseGoSymbolsFromRun(d) {
			key := sym.PkgDir + "\x00" + sym.PkgName + "\x00" + sym.Key
			delSyms[key] = append(delSyms[key], sym)
		}
	}
	addSyms := make(map[string][]goSymbolSnippet)
	for j, a := range addRuns {
		if matchedAdd[j] || !strings.HasSuffix(a.File, ".go") || a.PkgName == "" {
			continue
		}
		for _, sym := range parseGoSymbolsFromRun(a) {
			key := sym.PkgDir + "\x00" + sym.PkgName + "\x00" + sym.Key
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
			PkgName:   run.PkgName,
			Key:       key,
			StartLine: run.StartLine + int64(start-1) - lineOffset,
			EndLine:   run.StartLine + int64(end-1) - lineOffset,
			Lines:     lines,
			NormText:  normalizeBlockForHash(run.File, lines),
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
	return parseGoPackageClause(strings.Join(lines, "\n")) != ""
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
			if oldLines[i] == newLines[j] {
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
		if oldLines[i] == newLines[j] {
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
		header := "\n## Relocated / Unchanged Code Blocks\n"
		b.WriteString(header)
		omitted := 0
		for i, m := range report.ExactMoves {
			if i >= maxExactMoveMatches {
				omitted = len(report.ExactMoves) - i
				break
			}
			scope := "CROSS-PACKAGE / UNVERIFIED-PACKAGE MOVE — FULL REVIEW REQUIRED (export/boundary change possible)"
			if m.SamePackage && m.IsGo {
				scope = "same-package exact move — unchanged; do not treat as new surface unless call sites or boundaries changed"
			} else if m.SamePackage {
				scope = "same-directory exact move (non-Go) — unchanged; verify module/scope boundaries"
			}
			//Why: Repository-controlled file paths may contain newlines, backticks, or pipes;
			// sanitize before interpolating into prompt markdown outside code fences.
			line := fmt.Sprintf("- `%s:%d-%d` -> `%s:%d-%d` (%d lines): %s\n",
				sanitizeMarkdownModuleName(m.FromFile), m.FromStart, m.FromEnd,
				sanitizeMarkdownModuleName(m.ToFile), m.ToStart, m.ToEnd,
				m.LineCount, scope,
			)
			reserve := 96
			if b.Len()+len(line)+reserve > maxMovedSectionsBytes {
				omitted = len(report.ExactMoves) - i
				break
			}
			b.WriteString(line)
		}
		if omitted > 0 {
			fmt.Fprintf(&b, "- ... (%d additional relocated blocks omitted due to prompt budget)\n", omitted)
		}
	}
	if len(report.GoSymbolDiffs) > 0 {
		header := "\n## Go Symbol-Level Secondary Diffs (Moved + Modified — FULL REVIEW REQUIRED)\n"
		if b.Len()+len(header)+96 <= maxMovedSectionsBytes {
			b.WriteString(header)
			omitted := 0
			for i, s := range report.GoSymbolDiffs {
				fence := markdownCodeFence(s.Patch)
				entry := fmt.Sprintf("\n### `%s` (`%s:%d` -> `%s:%d`)\n%sdiff\n%s\n%s\n",
					sanitizeMarkdownModuleName(s.Key),
					sanitizeMarkdownModuleName(s.FromFile), s.FromStart,
					sanitizeMarkdownModuleName(s.ToFile), s.ToStart,
					fence, s.Patch, fence,
				)
				if b.Len()+len(entry)+96 > maxMovedSectionsBytes {
					omitted = len(report.GoSymbolDiffs) - i
					break
				}
				b.WriteString(entry)
			}
			if omitted > 0 {
				fmt.Fprintf(&b, "\n... (%d additional symbol secondary diffs omitted due to prompt budget)\n", omitted)
			}
		}
	}
	return b.String()
}

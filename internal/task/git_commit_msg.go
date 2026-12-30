package task

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// gitCommitLongOptions is the canonical list of `git commit` long options used to
// expand unambiguous Git parse-options abbreviations (e.g. `--mess` -> `--message`,
// `--cle` -> `--cleanup`, `--dry` -> `--dry-run`) so abbreviations cannot bypass policy.
var gitCommitLongOptions = []string{
	"--ahead-behind", "--all", "--allow-empty", "--allow-empty-message", "--amend",
	"--author", "--branch", "--cleanup", "--date", "--dry-run", "--edit", "--file",
	"--fixup", "--gpg-sign", "--help", "--include", "--interactive", "--long",
	"--message", "--no-ahead-behind", "--no-edit", "--no-gpg-sign", "--no-post-rewrite",
	"--no-signoff", "--no-status", "--no-verify", "--null", "--only", "--patch",
	"--pathspec-file-nul", "--pathspec-from-file", "--porcelain", "--quiet",
	"--reedit-message", "--reset-author", "--reuse-message", "--short", "--signoff",
	"--squash", "--status", "--template", "--trailer", "--untracked-files",
	"--verbose", "--verify",
}

func canonicalizeCommitLongOption(flagName string) string {
	if !strings.HasPrefix(flagName, "--") || len(flagName) <= 2 || strings.Contains(flagName, "=") {
		return flagName
	}
	match := ""
	for _, opt := range gitCommitLongOptions {
		if opt == flagName {
			return opt
		}
		if strings.HasPrefix(opt, flagName) {
			if match != "" {
				return flagName // ambiguous abbreviation
			}
			match = opt
		}
	}
	if match != "" {
		return match
	}
	return flagName
}

func commitOptionConsumesNextArg(arg string) bool {
	canon := canonicalizeCommitLongOption(arg)
	switch canon {
	case "-m", "--message",
		"-F", "--file",
		"-t", "--template",
		"-C", "--reuse-message",
		"-c", "--reedit-message",
		"--fixup", "--squash",
		"--author", "--date",
		"--cleanup", "--trailer",
		"--pathspec-from-file":
		return true
	}
	// Parse bundled short options (e.g. -am, -aF, -sC): if a required-value short
	// option appears at the end of the cluster with no attached value, it consumes
	// the next argument; if characters follow it in the same token, they are its
	// attached argument.
	if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 2 {
		shorts := arg[1:]
		for j := 0; j < len(shorts); j++ {
			switch shorts[j] {
			case 'S', 'u':
				//Why: -S (<keyid>) and -u (<mode>) take optional attached values;
				// any trailing characters in the same token are their value, never
				// another short flag, and they never consume the next argv token.
				return false
			case 'm', 'F', 't', 'C', 'c':
				return j == len(shorts)-1
			}
		}
	}
	return false
}

func commitHasAllFlag(commitArgs []string) bool {
	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if arg == "--" {
			break
		}
		if canonicalizeCommitLongOption(arg) == "--all" {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				switch arg[j] {
				case 'a':
					return true
				case 'S', 'u', 'm', 'F', 't', 'C', 'c':
					// Remainder of token (or next arg for required-value flags) is the option value, not flags.
					j = len(arg)
				}
			}
		}
		if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") && commitOptionConsumesNextArg(arg) {
			i++
		}
	}
	return false
}

func commitHasPathspecFromFileFlag(commitArgs []string) bool {
	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if arg == "--" {
			break
		}
		flagName, _, _ := strings.Cut(arg, "=")
		if len(flagName) >= len("--path") && (strings.HasPrefix("--pathspec-from-file", flagName) || strings.HasPrefix("--pathspec-file-nul", flagName)) {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") && commitOptionConsumesNextArg(arg) {
			i++
		}
	}
	return false
}

func extractCommitMessage(ctx context.Context, root *security.SafeRoot, repoRoot, resolvedDir string, cmdEnv, commitArgs []string) (string, error) {
	// Why: Model Git's commit-message precedence and --cleanup=scissors semantics so an
	// ignored `-t/--template` or text after a scissors cut line cannot satisfy the
	// Docs-Reviewed trailer check when the real commit message lacks it. Track explicit
	// message source presence independently of content and fail closed on unreadable
	// explicit sources so unreadable `-F`/`-C`/`--amend --no-edit` never falls back to `-t`.
	var explicitParts []string
	var templateParts []string
	var trailerParts []string
	cleanupMode := ""
	hasExplicitSource := false
	hasAmend := false
	hasNoEdit := false

	addShortVal := func(ch byte, val string) error {
		switch ch {
		case 'm':
			hasExplicitSource = true
			explicitParts = append(explicitParts, val)
		case 'F':
			hasExplicitSource = true
			content, err := readCommitMsgFile(root, repoRoot, resolvedDir, val)
			if err != nil {
				return fmt.Errorf("git commit policy gate blocked commit: cannot inspect commit message file %q: %w", val, err)
			}
			explicitParts = append(explicitParts, content)
		case 't':
			if content, err := readCommitMsgFile(root, repoRoot, resolvedDir, val); err == nil && content != "" {
				templateParts = append(templateParts, content)
			}
		case 'C', 'c':
			hasExplicitSource = true
			content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, val)
			if err != nil {
				return fmt.Errorf("git commit policy gate blocked commit: cannot inspect reused commit message %q: %w", val, err)
			}
			explicitParts = append(explicitParts, content)
		}
		return nil
	}

	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if arg == "--" {
			break
		}
		flagPart, eqVal, hasEq := strings.Cut(arg, "=")
		canonFlag := canonicalizeCommitLongOption(flagPart)
		switch {
		case canonFlag == "--message" && !hasEq:
			hasExplicitSource = true
			if i+1 < len(commitArgs) {
				explicitParts = append(explicitParts, commitArgs[i+1])
				i++
			}
		case canonFlag == "--message" && hasEq:
			hasExplicitSource = true
			explicitParts = append(explicitParts, eqVal)
		case canonFlag == "--file" && !hasEq:
			hasExplicitSource = true
			if i+1 < len(commitArgs) {
				content, err := readCommitMsgFile(root, repoRoot, resolvedDir, commitArgs[i+1])
				if err != nil {
					return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect commit message file %q: %w", commitArgs[i+1], err)
				}
				explicitParts = append(explicitParts, content)
				i++
			} else {
				return "", fmt.Errorf("git commit policy gate blocked commit: --file requires a path argument")
			}
		case canonFlag == "--file" && hasEq:
			hasExplicitSource = true
			content, err := readCommitMsgFile(root, repoRoot, resolvedDir, eqVal)
			if err != nil {
				return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect commit message file %q: %w", eqVal, err)
			}
			explicitParts = append(explicitParts, content)
		case canonFlag == "--template" && !hasEq:
			if i+1 < len(commitArgs) {
				if content, err := readCommitMsgFile(root, repoRoot, resolvedDir, commitArgs[i+1]); err == nil && content != "" {
					templateParts = append(templateParts, content)
				}
				i++
			}
		case canonFlag == "--template" && hasEq:
			if content, err := readCommitMsgFile(root, repoRoot, resolvedDir, eqVal); err == nil && content != "" {
				templateParts = append(templateParts, content)
			}
		case (canonFlag == "--reuse-message" || canonFlag == "--reedit-message") && !hasEq:
			hasExplicitSource = true
			if i+1 < len(commitArgs) {
				content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, commitArgs[i+1])
				if err != nil {
					return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect reused commit message %q: %w", commitArgs[i+1], err)
				}
				explicitParts = append(explicitParts, content)
				i++
			} else {
				return "", fmt.Errorf("git commit policy gate blocked commit: %s requires a commit argument", canonFlag)
			}
		case (canonFlag == "--reuse-message" || canonFlag == "--reedit-message") && hasEq:
			hasExplicitSource = true
			content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, eqVal)
			if err != nil {
				return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect reused commit message %q: %w", eqVal, err)
			}
			explicitParts = append(explicitParts, content)
		case canonFlag == "--amend" && !hasEq:
			hasAmend = true
		case canonFlag == "--no-edit" && !hasEq:
			hasNoEdit = true
		case canonFlag == "--cleanup" && !hasEq:
			if i+1 < len(commitArgs) {
				cleanupMode = strings.ToLower(strings.TrimSpace(commitArgs[i+1]))
				i++
			}
		case canonFlag == "--cleanup" && hasEq:
			cleanupMode = strings.ToLower(strings.TrimSpace(eqVal))
		case canonFlag == "--trailer" && !hasEq:
			if i+1 < len(commitArgs) {
				trailerParts = append(trailerParts, commitArgs[i+1])
				i++
			}
		case canonFlag == "--trailer" && hasEq:
			trailerParts = append(trailerParts, eqVal)
		case (canonFlag == "--author" || canonFlag == "--date" || canonFlag == "--fixup" || canonFlag == "--squash" || canonFlag == "--pathspec-from-file") && !hasEq:
			//Why: Skip separate value tokens of other value-taking options so their
			// values are never misparsed as commit message flags.
			if i+1 < len(commitArgs) {
				i++
			}
		case strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) >= 2:
			// Parse standalone or bundled short options (e.g. -am "msg", -aF file, -aC HEAD).
			shorts := arg[1:]
			for j := 0; j < len(shorts); j++ {
				ch := shorts[j]
				switch ch {
				case 'S', 'u':
					j = len(shorts) // remainder of token is optional attached value, not flags
				case 'm', 'F', 't', 'C', 'c':
					var val string
					if j+1 < len(shorts) {
						val = shorts[j+1:]
					} else if i+1 < len(commitArgs) {
						val = commitArgs[i+1]
						i++
					}
					if err := addShortVal(ch, val); err != nil {
						return "", err
					}
					j = len(shorts) // remainder consumed as option value
				}
			}
		}
	}

	if !hasExplicitSource && hasAmend && hasNoEdit {
		//Why: `git commit --amend --no-edit` reuses HEAD's message and ignores `-t/--template`.
		hasExplicitSource = true
		content, err := readReusedCommitMessage(ctx, repoRoot, resolvedDir, cmdEnv, "HEAD")
		if err != nil {
			return "", fmt.Errorf("git commit policy gate blocked commit: cannot inspect HEAD commit message for --amend --no-edit: %w", err)
		}
		explicitParts = append(explicitParts, content)
	}

	var bodyParts []string
	if hasExplicitSource {
		bodyParts = explicitParts
	} else {
		bodyParts = templateParts
	}
	body := strings.Join(bodyParts, "\n")
	if cleanupMode == "scissors" {
		body = stripGitScissorsTail(body)
	}
	if cleanupMode == "strip" || cleanupMode == "scissors" {
		commentPrefix := resolveGitCommentPrefix(ctx, repoRoot, resolvedDir, cmdEnv)
		body = stripGitCommentLines(body, commentPrefix)
	}
	if len(trailerParts) == 0 {
		return body, nil
	}
	if body == "" {
		return strings.Join(trailerParts, "\n"), nil
	}
	//Why: Separate --trailer entries into a trailing trailer paragraph (matching Git's
	// interpret-trailers layout) so strict trailing-block trailer verification recognizes them.
	return strings.TrimRight(body, "\r\n") + "\n\n" + strings.Join(trailerParts, "\n"), nil
}

func stripGitScissorsTail(msg string) string {
	//Why: Match Git's scissors line independent of leading commentChar (e.g. '#', ';', etc.)
	// so a custom core.commentChar cannot smuggle a Docs-Reviewed trailer past the scissors cut.
	lines := strings.Split(msg, "\n")
	for i, line := range lines {
		if isGitScissorsLine(line) {
			return strings.Join(lines[:i], "\n")
		}
	}
	return msg
}

func isGitScissorsLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	// Git's scissors marker starts with a comment prefix (e.g. '#', ';', '//')
	// followed by whitespace and a dash-flanked ">8" bar ("---- >8 ----").
	idx := strings.Index(trimmed, ">8")
	if idx <= 0 {
		return false
	}
	left := strings.TrimRight(trimmed[:idx], " \t")
	right := strings.TrimSpace(trimmed[idx+2:])
	if !strings.HasSuffix(left, "----") || !strings.HasPrefix(right, "----") {
		return false
	}
	if strings.Trim(right, "-") != "" {
		return false
	}
	prefixPart := strings.TrimRight(left, "-")
	if prefixPart == "" || (!strings.HasSuffix(prefixPart, " ") && !strings.HasSuffix(prefixPart, "\t")) {
		return false
	}
	return strings.TrimSpace(prefixPart) != ""
}

func resolveGitCommentPrefix(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string) string {
	// Check core.commentString first (Git >= 2.45), then core.commentChar; default "#".
	for _, key := range []string{"core.commentString", "core.commentChar"} {
		args := append([]string{}, security.SafeGitArgs(true)...)
		args = append(args, "-c", "safe.directory="+repoRoot)
		if resolvedDir != "" && resolvedDir != repoRoot {
			args = append(args, "-c", "safe.directory="+resolvedDir)
		}
		//Why: Mirror `git commit` effective comment-char resolution (non-security commit-message stripping); cmdEnv already strips ambient repo env.
		args = append(args, "config", "--get", key)
		cmd := exec.Command("git", args...)
		cmd.Dir = repoRoot
		cmd.Env = cmdEnv
		out, err := procutil.OutputWithContext(ctx, cmd)
		if err != nil {
			continue
		}
		val := strings.TrimRight(string(out), "\r\n")
		if val != "" && val != "auto" {
			return val
		}
	}
	return "#"
}

func stripGitCommentLines(msg, commentPrefix string) string {
	if commentPrefix == "" {
		commentPrefix = "#"
	}
	lines := strings.Split(msg, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(line, commentPrefix) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func readReusedCommitMessage(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("invalid commit reference %q", ref)
	}
	args := append([]string{}, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+repoRoot)
	if resolvedDir != "" && resolvedDir != repoRoot {
		args = append(args, "-c", "safe.directory="+resolvedDir)
	}
	args = append(args, "log", "-1", "--format=%B", trimmed, "--")
	cmd := exec.Command("git", args...)
	cmd.Dir = repoRoot
	cmd.Env = cmdEnv
	out, err := procutil.OutputWithContext(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("failed to read reused commit message for %q: %w", trimmed, err)
	}
	return string(out), nil
}

func readCommitMsgFile(root *security.SafeRoot, repoRoot, resolvedDir, filePath string) (string, error) {
	//Why: Never TrimSpace(filePath) before resolving; Git opens the exact raw path argument,
	// so trimming would inspect a different file than Git commits (e.g. " msg.txt " vs "msg.txt").
	if filePath == "" || filePath == "-" || strings.TrimSpace(filePath) == "" {
		return "", fmt.Errorf("commit message file %q cannot be statically inspected", filePath)
	}
	if root == nil {
		return "", fmt.Errorf("repository root unavailable for commit message file %q", filePath)
	}
	absPath := filePath
	if !filepath.IsAbs(absPath) {
		base := resolvedDir
		if base == "" {
			base = repoRoot
		}
		absPath = filepath.Join(base, filePath)
	}
	rel, err := filepath.Rel(repoRoot, filepath.Clean(absPath))
	if err != nil {
		return "", fmt.Errorf("commit message file %q cannot be resolved inside repository: %w", filePath, err)
	}
	cleanRel := filepath.ToSlash(filepath.Clean(rel))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", fmt.Errorf("commit message file %q is outside repository root", filePath)
	}
	b, err := security.ReadFileInRoot(root, cleanRel, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
		MaxBytes:        maxCommitMsgFileBytes,
	})
	if err != nil {
		return "", fmt.Errorf("cannot read commit message file %q: %w", filePath, err)
	}
	return string(b), nil
}

// hasTrailerLine reports whether trailer appears inside the trailing Git trailer block
// (the final non-empty paragraph of msg). Prose lines earlier in the commit body are ignored.
func hasTrailerLine(msg, trailer string) bool {
	target := strings.ToLower(strings.TrimSpace(trailer))
	if target == "" {
		return false
	}
	normalized := strings.ReplaceAll(msg, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	if end == 0 {
		return false
	}
	start := end
	for start > 0 && strings.TrimSpace(lines[start-1]) != "" {
		start--
	}
	//Why: Restrict trailer matching to the trailing trailer paragraph per Git trailer rules
	// so a quoted `Docs-Reviewed: no-change` line embedded in commit body prose cannot satisfy
	// the public-surface documentation gate.
	para := lines[start:end]
	sawTrailer := false
	for _, raw := range para {
		if (strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")) && sawTrailer {
			continue
		}
		if !isGitTrailerSyntaxLine(raw) {
			return false
		}
		sawTrailer = true
	}
	if !sawTrailer {
		return false
	}
	for _, raw := range para {
		if strings.ToLower(strings.TrimSpace(raw)) == target {
			return true
		}
	}
	return false
}

func isGitTrailerSyntaxLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 {
		return false
	}
	key := trimmed[:colon]
	for i := 0; i < len(key); i++ {
		c := key[i]
		isKeyChar := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
		if !isKeyChar {
			return false
		}
	}
	return true
}

// extractCommitPathspecs returns positional pathspec arguments passed to `git commit`
// (e.g. `git commit -m "msg" README.md` or `git commit -m "msg" -- docs/a.md`), which
// commit working-tree modifications directly without staging them in the index.
func extractCommitPathspecs(commitArgs []string) []string {
	var out []string
	afterDoubleDash := false
	for i := 0; i < len(commitArgs); i++ {
		arg := commitArgs[i]
		if afterDoubleDash {
			if strings.TrimSpace(arg) != "" {
				out = append(out, arg)
			}
			continue
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			// Skip the value of standalone or bundled flags that consume the next argument.
			if !strings.Contains(arg, "=") && commitOptionConsumesNextArg(arg) {
				i++
			}
			continue
		}
		if strings.TrimSpace(arg) != "" {
			out = append(out, arg)
		}
	}
	return out
}

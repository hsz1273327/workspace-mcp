package security

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

func scanGitConfigFile(cfgPath string, onRemote func(GitRemoteEntry)) error {
	//Why: Open and read repository git config via ReadRegularFileBounded (pinned parent dirfd,
	// O_NOFOLLOW|O_NONBLOCK, RegularOnly, and maxGitConfigScanBytes cap) to eliminate Lstat-then-Open
	// TOCTOU symlink/FIFO swaps and unbounded memory reads.
	rawBytes, err := ReadRegularFileBounded(cfgPath, maxGitConfigScanBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if errors.Is(err, ErrFileTooLarge) {
			slog.Warn("blocked control-plane git execution: repository .git/config exceeds size limit",
				"config_path", cfgPath,
			)
			return fmt.Errorf("refusing control-plane git execution: repository config %q exceeds %d bytes", cfgPath, maxGitConfigScanBytes)
		}
		slog.Warn("blocked control-plane git execution: unsafe repository git config",
			"config_path", cfgPath,
			"error", err,
		)
		return fmt.Errorf("refusing control-plane git execution: repository config %q: %w", cfgPath, err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(rawBytes)))
	scanner.Buffer(make([]byte, 0, 64*1024), maxGitConfigScanBytes+1)

	currentSection := ""
	currentSubsection := ""
	firstLine := true
	var pending strings.Builder
	pendingInQuotes := false
	processLine := func(rawLine string) error {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			return nil
		}
		if strings.HasPrefix(line, "[") {
			end := findSectionHeaderEnd(line)
			if end < 0 {
				//Why: Fail closed on unterminated [section headers in both ValidateRepoGitConfig
				// and ExtractRepoRemoteURLs so malformed .git/config files cannot silently parse
				// subsequent entries under a stale section or diverge between callers.
				return fmt.Errorf("refusing control-plane git execution: malformed section header in repository git config %q", cfgPath)
			}
			header := strings.TrimSpace(line[1:end])
			currentSection, currentSubsection = parseGitSectionHeader(header)
			if currentSection == "include" || currentSection == "includeif" {
				slog.Warn("blocked control-plane git execution due to unsafe repository .git/config section",
					"config_path", cfgPath,
					"section", currentSection,
				)
				return fmt.Errorf("refusing control-plane git execution: unsafe [%s] section in repository git config %q", currentSection, cfgPath)
			}
			// Git config permits a key=value assignment on the same line immediately after `]`.
			line = strings.TrimSpace(line[end+1:])
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				return nil
			}
		}

		if currentSection == "" {
			return nil
		}
		key := line
		val := ""
		if eq := strings.IndexByte(line, '='); eq >= 0 {
			key = line[:eq]
			val = strings.TrimSpace(line[eq+1:])
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			return nil
		}

		if reason, blocked := isUnsafeGitConfigEntry(currentSection, key, val); blocked {
			slog.Warn("blocked control-plane git execution due to unsafe repository .git/config entry",
				"config_path", cfgPath,
				"section", currentSection,
				"key", key,
				"reason", reason,
			)
			return fmt.Errorf("refusing control-plane git execution: unsafe [%s] %s in repository git config (%s)", currentSection, key, reason)
		}
		if onRemote != nil && currentSection == "remote" && (key == "url" || key == "pushurl") {
			onRemote(GitRemoteEntry{
				RemoteName: strings.ToLower(strings.TrimSpace(currentSubsection)),
				Key:        key,
				Value:      stripGitConfigValue(val),
			})
		}
		return nil
	}

	for scanner.Scan() {
		chunk := scanner.Text()
		if firstLine {
			chunk = strings.TrimPrefix(chunk, "\uFEFF")
			firstLine = false
		}
		//Why: Match Git's escape-aware line-continuation rules so even-count trailing
		// backslashes (`\\`), `#`/`;` comment lines ending in `\`, and inline comments
		// ending in `\` cannot merge a subsequent `[filter]`/`[credential]` header into
		// a benign section and bypass config validation.
		continued, nextInQuotes := gitConfigLineHasContinuation(chunk, pending.Len() > 0, pendingInQuotes)
		if continued {
			pending.WriteString(chunk[:len(chunk)-1])
			pendingInQuotes = nextInQuotes
			continue
		}
		pendingInQuotes = false
		if pending.Len() > 0 {
			pending.WriteString(chunk)
			chunk = pending.String()
			pending.Reset()
		}
		if err := processLine(chunk); err != nil {
			return err
		}
	}
	if pending.Len() > 0 {
		if err := processLine(pending.String()); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan repository git config %q: %w", cfgPath, err)
	}
	return nil
}

// gitConfigLineHasContinuation reports whether a physical .git/config line continues onto
// the next physical line per Git's config parser rules:
//   - Comment lines (`#` or `;`) and inline comments outside double quotes end at the
//     physical newline regardless of any trailing `\`.
//   - Line continuation applies only to value lines (after `=`) or already-continuing values.
//   - Backslashes are escape-aware: `\\` is an escaped literal backslash (not a continuation),
//     whereas a single unescaped trailing `\` (odd trailing count outside comments) continues.
func gitConfigLineHasContinuation(chunk string, continuing bool, inQuotes bool) (bool, bool) {
	scanStr := chunk
	if !continuing {
		trimmed := strings.TrimLeft(chunk, " \t")
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			return false, false
		}
		if trimmed[0] == '[' {
			end := findSectionHeaderEnd(trimmed)
			if end < 0 {
				return false, false
			}
			rest := strings.TrimLeft(trimmed[end+1:], " \t")
			if rest == "" || rest[0] == '#' || rest[0] == ';' {
				return false, false
			}
			eq := strings.IndexByte(rest, '=')
			if eq < 0 {
				return false, false
			}
			scanStr = rest[eq+1:]
		} else {
			eq := strings.IndexByte(trimmed, '=')
			if eq < 0 {
				return false, false
			}
			scanStr = trimmed[eq+1:]
		}
		inQuotes = false
	}
	for i := 0; i < len(scanStr); i++ {
		ch := scanStr[i]
		if ch == '\\' {
			if i+1 < len(scanStr) {
				i++
				continue
			}
			return true, inQuotes
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (ch == '#' || ch == ';') {
			return false, false
		}
	}
	return false, false
}

// parseGitSectionHeader parses both `[section "subsection"]` and legacy `[section.subsection]`
// headers, returning the lowercased section name and unquoted subsection name.
func parseGitSectionHeader(header string) (section, subsection string) {
	sep := strings.IndexAny(header, " \t\".")
	if sep < 0 {
		return strings.ToLower(strings.TrimSpace(header)), ""
	}
	section = strings.ToLower(strings.TrimSpace(header[:sep]))
	rest := strings.TrimSpace(header[sep:])
	if strings.HasPrefix(rest, ".") {
		return section, strings.TrimSpace(rest[1:])
	}
	if strings.HasPrefix(rest, "\"") && len(rest) >= 2 {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(rest); i++ {
			ch := rest[i]
			if escaped {
				b.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				break
			}
			b.WriteByte(ch)
		}
		return section, b.String()
	}
	return section, rest
}

func stripGitConfigValue(raw string) string {
	var b strings.Builder
	inQuotes := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if escaped {
			b.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuotes {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (ch == '#' || ch == ';') {
			break
		}
		b.WriteByte(ch)
	}
	return strings.TrimSpace(b.String())
}

func isUnsafeGitConfigEntry(section, key, val string) (string, bool) {
	switch section {
	case "core":
		switch key {
		case "worktree":
			return "repo-local core.worktree can redirect git operations outside the validated workspace", true
		case "bare":
			cleanedVal := strings.ToLower(strings.Trim(val, " \t\"'"))
			switch cleanedVal {
			case "", "false", "0", "no", "off":
				// Standard non-bare repository entry written by git init/clone.
			default:
				return "repo-local core.bare can alter git working-tree resolution", true
			}
		}
	case "http":
		switch key {
		case "sslverify":
			cleanedVal := strings.ToLower(strings.Trim(val, " \t\"'"))
			switch cleanedVal {
			case "true", "1", "yes", "on":
				// Explicitly enabled TLS verification is safe.
			default:
				return "repo-local http.sslVerify can disable TLS certificate verification", true
			}
		case "proxy", "extraheader":
			return "repo-local http." + key + " can redirect or tamper with control-plane HTTP requests", true
		}
	case "alias":
		return "repo-local git aliases can execute arbitrary shell commands", true
	case "filter":
		switch key {
		case "clean", "smudge", "process":
			return "repo-local git filter drivers can execute arbitrary commands", true
		}
	case "diff":
		switch key {
		case "command", "external", "textconv":
			return "repo-local git diff drivers can execute arbitrary commands", true
		}
	case "merge":
		if key == "driver" {
			return "repo-local git merge drivers can execute arbitrary commands", true
		}
	case "difftool":
		switch key {
		case "cmd", "path":
			return "repo-local git difftool." + key + " can execute arbitrary commands", true
		}
	case "mergetool":
		switch key {
		case "cmd", "path":
			return "repo-local git mergetool." + key + " can execute arbitrary commands", true
		}
	case "man":
		switch key {
		case "cmd", "path":
			return "repo-local git man." + key + " can execute arbitrary commands", true
		}
	case "browser":
		switch key {
		case "cmd", "path":
			return "repo-local git browser." + key + " can execute arbitrary commands", true
		}
	case "web":
		if key == "browser" {
			return "repo-local git web.browser can execute arbitrary commands", true
		}
	case "credential":
		if key == "helper" {
			cleanedVal := strings.Trim(val, " \t\"'")
			if cleanedVal != "" {
				return "repo-local credential.helper can execute arbitrary commands or redirect credentials", true
			}
		}
	case "gpg":
		switch key {
		case "program", "defaultkeycommand":
			return "repo-local gpg." + key + " can execute arbitrary commands", true
		}
	case "pager":
		return "repo-local [pager] entries can execute arbitrary commands", true
	case "commit", "tag":
		if key == "gpgsign" {
			return "repo-local gpgSign can trigger signing program execution", true
		}
	case "submodule":
		switch key {
		case "recurse", "update":
			return "repo-local submodule settings can execute arbitrary commands", true
		}
	case "uploadpack":
		if key == "packobjectshook" {
			return "repo-local uploadpack.packObjectsHook can execute arbitrary commands on the control plane", true
		}
	case "remote":
		switch key {
		case "uploadpack", "receivepack", "vcs":
			return "repo-local remote " + key + " can execute arbitrary commands or external helpers", true
		case "push", "mirror":
			return "repo-local remote " + key + " can force-update or mirror remote refs", true
		case "url", "pushurl":
			if reason, unsafe := isUnsafeRemoteURL(val); unsafe {
				return reason, true
			}
		}
	case "url":
		switch key {
		case "insteadof", "pushinsteadof":
			return "repo-local url." + key + " can redirect remote repository URLs", true
		}
	}
	return "", false
}

func isUnsafeRemoteURL(raw string) (string, bool) {
	cleaned := strings.TrimSpace(strings.Trim(raw, "\"'"))
	if cleaned == "" {
		return "", false
	}
	lower := strings.ToLower(cleaned)
	if strings.Contains(cleaned, "::") {
		return "repo-local remote url with remote-helper (::) syntax can execute arbitrary helpers", true
	}
	if strings.HasPrefix(lower, "file:") {
		return "repo-local remote url with file: transport can execute local upload-pack hooks", true
	}
	if strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "git://") {
		return "", false
	}
	if strings.Contains(cleaned, "://") {
		return "repo-local remote url uses a disallowed transport scheme", true
	}
	if strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, ".") || strings.HasPrefix(cleaned, "~") || strings.Contains(cleaned, "\\") {
		return "repo-local remote url pointing to a local filesystem path can trigger local git-upload-pack hooks", true
	}
	colonIdx := strings.IndexByte(cleaned, ':')
	slashIdx := strings.IndexByte(cleaned, '/')
	if colonIdx > 0 && (slashIdx < 0 || colonIdx < slashIdx) {
		hostPart := cleaned[:colonIdx]
		pathPart := cleaned[colonIdx+1:]
		if pathPart != "" &&
			!strings.HasPrefix(hostPart, "-") &&
			!strings.ContainsAny(hostPart, " \t") &&
			(strings.Contains(hostPart, "@") || strings.Contains(hostPart, ".")) {
			// Standard SCP-style SSH remote (e.g. git@github.com:owner/repo.git or github.com:owner/repo.git).
			return "", false
		}
	}
	return "repo-local remote url uses a disallowed or local transport", true
}

// findSectionHeaderEnd finds the closing ']' of a Git config section header,
// ignoring ']' characters inside double-quoted subsection names (and escaped quotes).
func findSectionHeaderEnd(line string) int {
	inQuotes := false
	escaped := false
	for i := 1; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inQuotes = false
			}
			continue
		}
		if ch == '"' {
			inQuotes = true
			continue
		}
		if ch == ']' {
			return i
		}
	}
	return -1
}

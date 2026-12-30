package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"
)

const gitConfigParseTimeout = 5 * time.Second

//Why: hand-rolled NUL-record splitter over `git config --no-includes --file - --list -z`
// output; all git config syntax parsing is delegated to Git itself.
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

	//Why: Delegate config syntax parsing (BOM, quoting, escapes, line continuations,
	// inline comments, legacy dot subsections, and malformed header detection) to Git's
	// own parser via --no-includes --file - --list -z over the already-validated bytes
	// on stdin, rather than maintaining a hand-rolled parser that can drift from Git.
	parsedOut, err := parseGitConfigWithGit(rawBytes)
	if err != nil {
		slog.Warn("blocked control-plane git execution: malformed repository git config",
			"config_path", cfgPath,
			"error", err,
		)
		return fmt.Errorf("refusing control-plane git execution: malformed repository git config %q: %w", cfgPath, err)
	}

	for _, rec := range bytes.Split(parsedOut, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		fullKey, val := splitGitConfigRecord(rec)
		section, subsection, key, ok := splitGitConfigKey(fullKey)
		if !ok {
			return fmt.Errorf("refusing control-plane git execution: malformed config key %q in repository git config %q", fullKey, cfgPath)
		}
		if section == "include" || section == "includeif" {
			slog.Warn("blocked control-plane git execution due to unsafe repository .git/config section",
				"config_path", cfgPath,
				"section", section,
			)
			return fmt.Errorf("refusing control-plane git execution: unsafe [%s] section in repository git config %q", section, cfgPath)
		}
		if reason, blocked := isUnsafeGitConfigEntry(section, key, val); blocked {
			slog.Warn("blocked control-plane git execution due to unsafe repository .git/config entry",
				"config_path", cfgPath,
				"section", section,
				"key", key,
				"reason", reason,
			)
			return fmt.Errorf("refusing control-plane git execution: unsafe [%s] %s in repository git config (%s)", section, key, reason)
		}
		if onRemote != nil && section == "remote" && (key == "url" || key == "pushurl") {
			onRemote(GitRemoteEntry{
				RemoteName: strings.ToLower(strings.TrimSpace(subsection)),
				Key:        key,
				Value:      strings.TrimSpace(val),
			})
		}
	}
	return nil
}

func parseGitConfigWithGit(rawBytes []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitConfigParseTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "config", "--no-includes", "--file", "-", "--list", "-z")
	cmd.Stdin = bytes.NewReader(rawBytes)
	cmd.Env = isolatedGitConfigParseEnv()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func isolatedGitConfigParseEnv() []string {
	//Why: Strip inherited GIT_* variables and point global/system config at os.DevNull
	// so `git config --file - --list -z` parses strictly the stdin buffer with zero
	// interference from host or caller environment variables.
	base := os.Environ()
	env := make([]string, 0, len(base)+5)
	for _, kv := range base {
		if strings.HasPrefix(kv, "GIT_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_SYSTEM="+os.DevNull,
		"GIT_CONFIG_COUNT=0",
		"GIT_TERMINAL_PROMPT=0",
	)
}

func splitGitConfigRecord(rec []byte) (fullKey, val string) {
	if nl := bytes.IndexByte(rec, '\n'); nl >= 0 {
		return string(rec[:nl]), string(rec[nl+1:])
	}
	//Why: In `git config --list -z`, a record without a newline represents a bare key
	// (no `=`), which Git evaluates as boolean true.
	return string(rec), "true"
}

func splitGitConfigKey(fullKey string) (section, subsection, key string, ok bool) {
	firstDot := strings.IndexByte(fullKey, '.')
	lastDot := strings.LastIndexByte(fullKey, '.')
	if firstDot <= 0 || lastDot >= len(fullKey)-1 {
		return "", "", "", false
	}
	section = strings.ToLower(fullKey[:firstDot])
	key = strings.ToLower(fullKey[lastDot+1:])
	if lastDot > firstDot {
		subsection = fullKey[firstDot+1 : lastDot]
	}
	return section, subsection, key, true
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

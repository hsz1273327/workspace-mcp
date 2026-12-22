package security

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func (s *BuiltinOAuthServer) validateStateFilePath() (dir string, base string, err error) {
	cleaned := filepath.Clean(strings.TrimSpace(s.stateFile))
	if !filepath.IsAbs(cleaned) {
		return "", "", fmt.Errorf("state_file %q must be an absolute path", s.stateFile)
	}
	dir = filepath.Dir(cleaned)
	base = filepath.Base(cleaned)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return "", "", fmt.Errorf("state_file %q must reference a file", s.stateFile)
	}
	return dir, base, nil
}

func (s *BuiltinOAuthServer) loadStateFile() error {
	dir, base, err := s.validateStateFilePath()
	if err != nil {
		return err
	}
	//Why: Reject a symlinked parent directory or symlinked/over-permissive state_file
	// and read via fd-pinned SafeRoot (O_NOFOLLOW + RegularOnly + bounded size) so
	// untrusted co-tenants cannot swap or plant refresh token hashes via symlinks/FIFOs.
	if dirInfo, lerr := os.Lstat(dir); lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return lerr
	} else if dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state_file parent directory %q must not be a symlink", dir)
	}
	root, err := OpenSafeRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()

	f, err := OpenReadOnlyInRoot(root, base, SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		DenyHardlinks:  true,
		MaxBytes:       builtinMaxStateFileBytes,
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("state_file %q has overly permissive mode %04o (group/other permissions must be 0, e.g. 0600)", s.stateFile, info.Mode().Perm())
	}
	if !fileOwnedByCurrentUser(info) {
		return fmt.Errorf("state_file %q must be owned by the current process user", s.stateFile)
	}
	if info.Size() > builtinMaxStateFileBytes {
		return fmt.Errorf("state_file %q: %w", s.stateFile, ErrFileTooLarge)
	}
	raw, err := io.ReadAll(io.LimitReader(f, builtinMaxStateFileBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > builtinMaxStateFileBytes {
		return fmt.Errorf("state_file %q: %w", s.stateFile, ErrFileTooLarge)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var st persistedOAuthState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	now := s.nowFunc()
	for h, rec := range st.RefreshTokens {
		if now.Before(rec.ExpiresAt) {
			s.refreshTokens[h] = rec
		}
	}
	nowUnix := now.Unix()
	if s.revokedDashboardJTIs == nil {
		s.revokedDashboardJTIs = make(map[string]int64)
	}
	for jti, exp := range st.RevokedDashboardJTIs {
		if jti != "" && exp > nowUnix {
			s.revokedDashboardJTIs[jti] = exp
		}
	}
	return nil
}

func (s *BuiltinOAuthServer) saveStateFileLocked() error {
	if s.stateFile == "" {
		return nil
	}
	dir, base, err := s.validateStateFilePath()
	if err != nil {
		return err
	}
	//Why: Enforce the same symlink and ownership checks on write as on read, and pin the
	// parent directory via *os.Root so temp-file creation, atomic rename, and dir sync
	// cannot be redirected outside the intended directory by a symlink swap.
	dirInfo, lerr := os.Lstat(dir)
	if errors.Is(lerr, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return mkErr
		}
		dirInfo, lerr = os.Lstat(dir)
	}
	if lerr != nil {
		return lerr
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state_file parent directory %q must not be a symlink", dir)
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("state_file parent path %q is not a directory", dir)
	}
	root, err := OpenSafeOSRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	rootInfo, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !fileOwnedByCurrentUser(rootInfo) {
		return fmt.Errorf("state_file parent directory %q must be owned by the current process user", dir)
	}
	if existing, statErr := root.Lstat(base); statErr == nil && existing.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state_file %q must not be a symlink", s.stateFile)
	}

	//Why: Snapshot active dashboard revocations under s.dashboardMu (always acquired after s.mu)
	// so logout revocations survive server restarts when a persistent signing secret is configured.
	now := time.Now()
	if s.nowFunc != nil {
		now = s.nowFunc()
	}
	nowUnix := now.Unix()
	var revokedCopy map[string]int64
	s.dashboardMu.Lock()
	s.pruneRevokedDashboardJTIsLocked(nowUnix)
	if len(s.revokedDashboardJTIs) > 0 {
		revokedCopy = make(map[string]int64, len(s.revokedDashboardJTIs))
		for jti, exp := range s.revokedDashboardJTIs {
			revokedCopy[jti] = exp
		}
	}
	s.dashboardMu.Unlock()
	raw, err := json.MarshalIndent(persistedOAuthState{
		RefreshTokens:        s.refreshTokens,
		RevokedDashboardJTIs: revokedCopy,
	}, "", "  ")
	if err != nil {
		return err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpName := ".oauth-state-" + hex.EncodeToString(nonce[:]) + ".tmp"
	tmp, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = root.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanupTmp()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanupTmp()
		return err
	}
	//Why: Sync the temp file before closing and renaming so a sudden crash or power loss
	// cannot persist an empty/truncated OAuth state file that would fail-closed on restart.
	if err := tmp.Sync(); err != nil {
		cleanupTmp()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	if err := root.Rename(tmpName, base); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	if df, derr := root.Open("."); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

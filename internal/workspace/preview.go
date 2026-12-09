package workspace

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ReadFileBytes reads a bounded regular file from a validated workspace path (alias or canonical)
// and returns its base filename and raw bytes.
func (s *Service) ReadFileBytes(target string, maxBytes int64) (string, []byte, error) {
	if maxBytes <= 0 {
		return "", nil, errors.New("maxBytes must be positive")
	}
	fullPath, err := s.guard.Resolve(target)
	if err != nil {
		return "", nil, err
	}
	info, err := os.Stat(fullPath)
	if err != nil {
		return "", nil, fmt.Errorf("stat file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, errors.New("path must refer to a regular file")
	}
	if info.Size() > maxBytes {
		return "", nil, fmt.Errorf("file size %d exceeds maximum allowed %d bytes", info.Size(), maxBytes)
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return "", nil, fmt.Errorf("open file: %w", err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", nil, fmt.Errorf("read file: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return "", nil, fmt.Errorf("file size exceeds maximum allowed %d bytes", maxBytes)
	}
	return filepath.Base(fullPath), data, nil
}

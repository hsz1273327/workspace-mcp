package workspace

import (
	"fmt"
	"io"
	"math"
	"path/filepath"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

// ReadFileBytes reads a bounded regular file from a validated workspace path (alias or canonical)
// and returns its base filename and raw bytes.
func (s *Service) ReadFileBytes(target string, maxBytes int64) (string, []byte, error) {
	if maxBytes <= 0 {
		return "", nil, errcode.New(errcode.InvalidParams, "maxBytes must be positive")
	}
	f, fullPath, err := s.guard.Open(target)
	if err != nil {
		return "", nil, fmt.Errorf("open file: %w", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("stat file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, errcode.New(errcode.InvalidParams, "path must refer to a regular file")
	}
	if info.Size() > maxBytes {
		return "", nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("file size %d exceeds maximum allowed %d bytes", info.Size(), maxBytes))
	}

	readLimit := int64(math.MaxInt64)
	if maxBytes < math.MaxInt64 {
		readLimit = maxBytes + 1
	}
	data, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return "", nil, fmt.Errorf("read file: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return "", nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("file size exceeds maximum allowed %d bytes", maxBytes))
	}
	return filepath.Base(fullPath), data, nil
}

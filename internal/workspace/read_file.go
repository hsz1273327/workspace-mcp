package workspace

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// ReadFile reads a bounded line range from a file within the workspace root.
func (s *Service) ReadFile(target string, startLine, maxLines int) (*ReadFileResult, error) {
	return s.ReadFileContext(context.Background(), target, startLine, maxLines)
}

// ReadFileContext reads a bounded line range from a file within the workspace root,
// checking ctx cancellation periodically while scanning up to maxReadSourceFileBytes.
func (s *Service) ReadFileContext(ctx context.Context, target string, startLine, maxLines int) (*ReadFileResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if startLine <= 0 {
		startLine = 1
	}
	if maxLines <= 0 {
		maxLines = defaultReadLines
	}
	if maxLines > maxReadLines {
		maxLines = maxReadLines
	}

	f, resolved, err := s.guard.Open(target)
	if err != nil {
		return nil, fmt.Errorf("open file %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	fdStat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened file %q: %w", target, err)
	}
	if fdStat.IsDir() {
		return nil, fmt.Errorf("path %q is a directory", target)
	}
	if !fdStat.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", target)
	}
	if fdStat.Size() > maxReadSourceFileBytes {
		return nil, fmt.Errorf("file %q exceeds maximum readable size of %d bytes", target, maxReadSourceFileBytes)
	}

	limited := &io.LimitedReader{R: f, N: maxReadSourceFileBytes + 1}
	reader := bufio.NewReaderSize(limited, 64*1024)

	var out strings.Builder
	totalLines := 0
	endLine := startLine - 1
	truncated := false
	emitted := false
	capReached := false
	writtenBytes := 0

	for {
		if totalLines&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("scan file %q: %w", target, readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		totalLines++
		if totalLines < startLine {
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if totalLines >= startLine+maxLines {
			truncated = true
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if capReached {
			truncated = true
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		line := strings.TrimSuffix(string(rawLine), "\n")
		line = strings.TrimSuffix(line, "\r")
		sepBytes := 0
		if emitted {
			sepBytes = 1
		}
		if writtenBytes+sepBytes+len(line) > maxReadFileBytes {
			truncated = true
			capReached = true
			if !emitted {
				// First line in range exceeds maxReadFileBytes: emit a bounded prefix
				// rather than returning empty content for single-line minified files.
				prefix := line
				if len(prefix) > maxReadFileBytes {
					cut := maxReadFileBytes
					for cut > 0 && !utf8.RuneStart(prefix[cut]) {
						cut--
					}
					prefix = prefix[:cut]
				}
				out.WriteString(prefix)
				writtenBytes += len(prefix)
				emitted = true
				endLine = totalLines
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if sepBytes > 0 {
			out.WriteByte('\n')
			writtenBytes++
		}
		out.WriteString(line)
		writtenBytes += len(line)
		emitted = true
		endLine = totalLines
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("file %q exceeds maximum readable size of %d bytes", target, maxReadSourceFileBytes)
	}
	if !emitted {
		//Why: When startLine is beyond EOF (or the file is empty), return EndLine=0
		// so callers never observe EndLine > TotalLines.
		endLine = 0
	}

	rel, err := filepath.Rel(s.guard.Root(), resolved)
	if err != nil {
		rel = resolved
	}

	return &ReadFileResult{
		Path:       filepath.ToSlash(rel),
		Content:    out.String(),
		StartLine:  startLine,
		EndLine:    endLine,
		TotalLines: totalLines,
		Truncated:  truncated,
	}, nil
}

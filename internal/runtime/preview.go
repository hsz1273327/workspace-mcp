package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
)

const devContainerReadFileScript = `if [ ! -f "$1" ]; then echo "file not found or not a regular file" >&2; exit 2; fi; exec cat -- "$1"`

type cappedByteWriter struct {
	buf      bytes.Buffer
	maxBytes int64
	exceeded bool
	onExceed func()
}

func (w *cappedByteWriter) Write(p []byte) (int, error) {
	if w.exceeded {
		return len(p), nil
	}
	rem := w.maxBytes - int64(w.buf.Len())
	if int64(len(p)) > rem {
		w.exceeded = true
		if w.onExceed != nil {
			w.onExceed()
		}
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

// ReadFile reads a bounded regular file from inside the repository's Dev Container
// (such as /tmp/demo.mp3) without modifying .devcontainer/devcontainer.json or adding mounts.
func (e *DevContainerExecutor) ReadFile(ctx context.Context, workspaceFolder, containerPath string, maxBytes int64) ([]byte, error) {
	folder := strings.TrimSpace(workspaceFolder)
	if folder == "" {
		return nil, errors.New("workspace folder cannot be empty")
	}
	cleanPath, err := validateContainerPath(containerPath)
	if err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		return nil, errors.New("maxBytes must be positive")
	}
	if err := e.EnsureUp(ctx, folder); err != nil {
		return nil, err
	}

	readCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(readCtx, e.cli, "exec", "--workspace-folder", folder, "sh", "-c", devContainerReadFileScript, "_", cleanPath)
	cmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	//Why: Route stdout through a capped io.Writer with RunWithContext + WaitDelay instead of
	// io.ReadAll(StdoutPipe) before cmd.Wait so an escaped descendant holding stdout open
	// cannot hang ReadContainerFile past readCtx's deadline.
	stdoutBuf := &cappedByteWriter{
		maxBytes: maxBytes,
		onExceed: cancel,
	}
	cmd.Stdout = stdoutBuf
	const maxReadFileStderrBytes = 64 * 1024
	stderrBuf := &boundedOutputBuffer{limit: maxReadFileStderrBytes}
	cmd.Stderr = stderrBuf

	waitErr := procutil.RunWithContext(readCtx, cmd)
	if stdoutBuf.exceeded {
		return nil, fmt.Errorf("container file %q exceeds maximum allowed size of %d bytes", cleanPath, maxBytes)
	}
	if waitErr != nil {
		errMsg := strings.TrimSpace(stderrBuf.buf.String())
		if stderrBuf.truncated {
			errMsg += "... [stderr truncated]"
		}
		if errMsg != "" {
			return nil, fmt.Errorf("read container file %q failed: %s", cleanPath, errMsg)
		}
		return nil, fmt.Errorf("read container file %q failed: %w", cleanPath, waitErr)
	}

	e.Touch(folder)
	return stdoutBuf.buf.Bytes(), nil
}

// ReadContainerFile extracts a bounded regular file from inside the Dev Container associated
// with projectName/repoRoot. Rejects repositories that do not run in DevContainer mode so
// container_path can never be used to read arbitrary host filesystem paths.
func (r *Router) ReadContainerFile(ctx context.Context, projectName, repoRoot, containerPath string, maxBytes int64) ([]byte, error) {
	execBackend, err := r.ResolveChecked(projectName, repoRoot)
	if err != nil {
		return nil, err
	}
	if execBackend.Mode() != ModeDevContainer {
		return nil, errors.New("container_path is only supported for repositories running in DevContainer mode; pass a workspace path via 'path' instead")
	}
	return r.devContainer.ReadFile(ctx, repoRoot, containerPath, maxBytes)
}

func validateContainerPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("container_path cannot be empty")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("container_path contains invalid null byte")
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", errors.New("container_path must be an absolute path inside the container (e.g. /tmp/demo.mp3)")
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") || cleaned == "/" {
		return "", fmt.Errorf("invalid container_path %q", raw)
	}
	return cleaned, nil
}

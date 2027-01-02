package task

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

// wrapErrCode attaches a typed errcode to err while keeping errcode.Error.Message
// strictly static (never embedding raw stderr/secrets/diffs) and preserving both
// errcode.CodeOf and the full underlying error chain/message for callers.
func wrapErrCode(code errcode.Code, summary string, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errcode.CodeOf(err); ok {
		return err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", errcode.New(errcode.ExecTimeout, "operation timed out"), err)
	}
	if errors.Is(err, exec.ErrNotFound) {
		return err
	}
	return fmt.Errorf("%w: %w", errcode.New(code, summary), err)
}

// forgeCLIError classifies a failed or timed-out forge CLI (gh/tea) invocation with a
// typed errcode while keeping CLI output strictly outside errcode.Error.Message.
func forgeCLIError(cli, action string, res *SyncResult) error {
	if res == nil {
		return errcode.Newf(errcode.UpstreamError, "%s %s failed", cli, action)
	}
	if res.TimedOut {
		return errcode.Newf(errcode.ExecTimeout, "%s %s timed out", cli, action)
	}
	base := errcode.Newf(errcode.UpstreamError, "%s %s failed (exit %d)", cli, action, res.ExitCode)
	if out := strings.TrimSpace(res.Output); out != "" {
		return fmt.Errorf("%w: %s", base, out)
	}
	return base
}

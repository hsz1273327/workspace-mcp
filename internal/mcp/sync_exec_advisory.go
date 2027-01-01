package mcp

import (
	"context"
	"fmt"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

const slowSyncAdvisoryCap = 25 * time.Second

// syncCommandResponse wraps task.SyncResult at the MCP transport layer so
// MCP-specific advisory hints keep internal/task transport-neutral.
type syncCommandResponse struct {
	*task.SyncResult
	Hint string `json:"hint,omitempty"`
}

func maxSyncTimeoutFromDeps(deps Dependencies) time.Duration {
	if deps.Config == nil {
		return 0
	}
	return deps.Config.Execution.MaxSyncTimeout.Duration
}

// slowSyncAdvisoryThreshold returns the duration threshold at which a synchronous
// run_bash/run_python MCP call emits a read-only start_bg advisory hint.
// Why: Capping at min(25s, 60% of max_sync_timeout) fires at >=25s under the default
// 45s cap (matching production RPC warning headroom) while scaling proportionally when
// operators configure a lower max_sync_timeout.
func slowSyncAdvisoryThreshold(maxSyncTimeout time.Duration) time.Duration {
	if maxSyncTimeout <= 0 {
		return slowSyncAdvisoryCap
	}
	proportional := (maxSyncTimeout * 3) / 5
	if proportional > 0 && proportional < slowSyncAdvisoryCap {
		return proportional
	}
	return slowSyncAdvisoryCap
}

func buildSlowSyncAdvisoryHint(res *task.SyncResult, maxSyncTimeout time.Duration) string {
	if res == nil {
		return ""
	}
	duration := time.Duration(res.DurationMs) * time.Millisecond
	if res.TimedOut {
		//Why: Report actual elapsed duration rather than configured timeout so a
		// shorter parent-context deadline never claims a longer limit than elapsed.
		return fmt.Sprintf(
			"Command timed out after %s. For long-running builds, tests, or installs, use start_bg + bg_task(action=\"wait\") instead of retrying synchronously.",
			duration.Round(100*time.Millisecond),
		)
	}
	if duration < slowSyncAdvisoryThreshold(maxSyncTimeout) {
		return ""
	}
	if maxSyncTimeout > 0 {
		return fmt.Sprintf(
			"Slow synchronous command (%s; sync cap %s). Prefer start_bg + bg_task(action=\"wait\") for long-running tests, builds, or installs to avoid hitting the RPC timeout.",
			duration.Round(100*time.Millisecond),
			maxSyncTimeout.Round(time.Millisecond),
		)
	}
	return fmt.Sprintf(
		"Slow synchronous command (%s). Prefer start_bg + bg_task(action=\"wait\") for long-running tests, builds, or installs to avoid hitting the RPC timeout.",
		duration.Round(100*time.Millisecond),
	)
}

func syncCommandToolResult(ctx context.Context, res *task.SyncResult, maxSyncTimeout time.Duration, authz *security.ClientAuthorizer) (*sdkmcp.CallToolResult, any, error) {
	var hint string
	if authz != nil && authz.AuthorizeTool(ctx, "start_bg") && authz.AuthorizeTool(ctx, security.ToolBGTask) {
		hint = buildSlowSyncAdvisoryHint(res, maxSyncTimeout)
	}
	return jsonToolResult(&syncCommandResponse{SyncResult: res, Hint: hint})
}

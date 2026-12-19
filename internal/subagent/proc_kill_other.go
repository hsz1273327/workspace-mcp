//go:build !linux

package subagent

const subagentRunIDEnv = "WORKSPACE_MCP_SUBAGENT_RUN_ID"

// killDirectTaggedProcesses is a no-op on non-Linux platforms where /proc/<pid>/environ
// is unavailable.
func killDirectTaggedProcesses(string) {}

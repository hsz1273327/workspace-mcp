// Package mcpbridge connects to configured downstream Streamable HTTP MCP
// servers using github.com/modelcontextprotocol/go-sdk over workspace-mcp's
// hardened httpx/netguard transport. It performs one-shot startup tool
// discovery and proxies authorized CallTool invocations with concurrency caps.
package mcpbridge

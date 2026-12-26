// Package customapi implements declarative, host-reachable custom HTTP API tools
// registered as sideloaded MCP tools. It compiles endpoint JSON Schemas once at
// startup, enforces per-tool and global synchronous concurrency budgets, and routes
// every outbound call through internal/sideload/httpx security guardrails.
package customapi

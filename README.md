# workspace-mcp

English | [简体中文](README.zh-CN.md)

A self-hosted control-plane Model Context Protocol (MCP) server written in Go for personal development and remote engineering collaboration. It bridges remote LLM clients (exposed via Cloudflare Tunnel + Access) with local or home-server workspaces over MCP Streamable HTTP.

## Core Capabilities

- **Decoupled Control Plane & Runtime**: Mounts a single parent workspaces directory and reuses project-level `.devcontainer/devcontainer.json` on demand (`devcontainer up` / `devcontainer exec`), avoiding bloated all-in-one images and container-in-container overhead.
- **Configuration Over Code**: All path mappings, runtime routing policies, timeout/resource limits, and authentication settings are injected via external YAML configuration and environment variables. Only the sanitized `config.example.yaml` template is committed.
- **Security First**: Production deployments enforce Cloudflare Access JWT validation; all file and working-directory operations are strictly confined to configured workspace roots; oversized command output is truncated with full logs persisted to disk and sensitive environment variables redacted.
- **Synchronous & Background Task Lifecycle**: Supports bounded synchronous command execution and process-group-backed (`Setpgid`) background tasks to prevent gateway timeouts and orphan processes.

## Repository Structure

```text
.
├── .github/workflows/
│   ├── feature-test.yml       # Vet, race tests, lint & build check (feature* branches only)
│   └── release.yml            # Cross-platform binary build & GitHub Release asset upload
├── cmd/workspace-mcp/         # Server entrypoint and graceful shutdown
├── docs/architecture.md       # Architecture design, security model & MVP tool inventory
├── internal/
│   ├── config/                # External config loading, env overrides & startup validation
│   ├── mcp/                   # Official Go MCP SDK Streamable HTTP server & tool registry
│   ├── runtime/               # Direct / DevContainer executors and routing policy
│   ├── security/              # Cloudflare Access JWT auth, path guard & output redaction
│   ├── task/                  # Sync execution and process-group background task manager
│   └── workspace/             # Workspace discovery, safe file reading, search & Git status
├── config.example.yaml        # Sanitized configuration template
├── README.zh-CN.md            # Simplified Chinese documentation
└── go.mod
```

## Development & Release Workflow

1. **Issue-Driven Feature Branches**: Every feature starts with an Issue and is developed on a `feature/` (or `feature`-prefixed) branch cut from `master`.
2. **Feature-Only Test Workflow**: `.github/workflows/feature-test.yml` runs automatically **only on pushes to `feature`-prefixed branches** (and manual dispatch); merging into `master` does not re-trigger test runs.
3. **Release Automation**: Publishing a GitHub Release triggers `.github/workflows/release.yml` to cross-compile binaries (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`), generate SHA-256 checksums, and attach archives to the release.
4. **Security Hygiene**: Never commit real `config.yaml`, secrets, tokens, internal network topology, or personal local absolute paths.

For detailed module boundaries and security design, see [docs/architecture.md](docs/architecture.md).

# workspace-mcp

English | [简体中文](README.zh-CN.md)

A self-hosted control-plane Model Context Protocol (MCP) server written in Go for personal development and remote engineering collaboration. It bridges remote LLM clients (exposed via Cloudflare Tunnel + Access) with local or home-server workspaces over MCP Streamable HTTP.

## Core Capabilities

- **Canonical `<host>/<owner>/<repo>` Workspace Layout**: Organizes all repositories under `<workspace.root>/<host>/<owner>/<repo>` (for example, `github.com/example-org/demo` and `gitea.example.com/team/demo`), mirroring Git URLs 1-to-1 and eliminating name collisions across multiple Git hosts.
- **Decoupled Control Plane & Runtime**: Mounts a single parent workspaces directory and reuses project-level `.devcontainer/devcontainer.json` on demand (`devcontainer up` / `devcontainer exec`), with optional idle container reclamation.
- **Configuration Over Code**: All path mappings, runtime routing policies, timeout/resource limits, email notifications, and authentication settings are injected via external YAML/JSON configuration and environment variables. Only sanitized templates (`config.example.yaml`, `docker-compose.example.yml`, `.env.example`) are committed.
- **Security First**: Production deployments enforce Cloudflare Access JWT validation (with bounded JWKS stale fallback); all file and working-directory operations are strictly confined to configured workspace roots and allowlists; oversized command output is truncated with full logs persisted to disk and sensitive environment variables redacted.
- **Synchronous, Background & Async Wake-Up Lifecycle**: Supports bounded synchronous command execution, process-group-backed (`Setpgid`) background tasks with `wait_bg`, automatic retention/log cleanup, and optional SMTP completion email alerts with configurable subject prefixes to wake up remote agents.

## Repository Structure

```text
.
├── .github/workflows/
│   ├── feature-test.yml            # Vet, race tests, lint & build check (feature* branches only)
│   ├── release.yml                 # Cross-platform binary build & GitHub Release asset upload
│   └── docker-release.yaml         # Multi-arch (amd64/arm64) container publish on Release
├── cmd/workspace-mcp/              # Server entrypoint, housekeeping loop & graceful shutdown
├── docs/
│   ├── architecture.md             # Architecture design, security model & tool inventory
│   └── deployment-and-resources.md # Resource budgeting, Docker Compose & systemd deployment
├── internal/
│   ├── config/                     # External config loading, env overrides & startup validation
│   ├── mcp/                        # Official Go MCP SDK Streamable HTTP server & tool registry
│   ├── notify/                     # Optional SMTP email completion notifier (TLS/STARTTLS)
│   ├── runtime/                    # Direct / DevContainer executors, routing & idle reclamation
│   ├── security/                   # Cloudflare Access JWT auth, path guard & output redaction
│   ├── task/                       # Sync execution, background tasks, retention & log GC
│   └── workspace/                  # <host>/<owner>/<repo> discovery, file reading, rg search & Git status
├── Dockerfile                      # Multi-stage minimal Alpine image (~25 MiB) with healthcheck
├── docker-compose.example.yml      # Sanitized Docker Compose + optional cloudflared sidecar
├── config.example.yaml             # Sanitized configuration template
├── .env.example                    # Sanitized environment template for Compose
├── README.zh-CN.md                 # Simplified Chinese documentation
└── go.mod
```

## Development & Release Workflow

1. **Issue-Driven Feature Branches**: Every feature starts with an Issue and is developed on a `feature/` (or `feature`-prefixed) branch cut from `master`.
2. **Feature-Only Test Workflow**: `.github/workflows/feature-test.yml` runs automatically **only on pushes to `feature`-prefixed branches** (and manual dispatch); merging into `master` does not re-trigger test runs.
3. **Release Automation**: Publishing a GitHub Release triggers cross-platform binary builds (`release.yml`) and multi-arch container publishing (`docker-release.yaml` to GHCR and optionally Docker Hub).
4. **Security Hygiene**: Never commit real `config.yaml`, `.env`, secrets, tokens, internal network topology, or personal local absolute paths.

For detailed design and deployment instructions, see [docs/architecture.md](docs/architecture.md) and [docs/deployment-and-resources.md](docs/deployment-and-resources.md).

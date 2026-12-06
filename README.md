# workspace-mcp

[English](README.md) | [简体中文](README.zh-CN.md)

A self-hosted control-plane Model Context Protocol (MCP) server written in Go for remote workspace engineering over Cloudflare Tunnel + Access.

## Core Capabilities

- **Canonical `<host>/<owner>/<repo>` Workspace Layout**: Organizes all repositories under `<workspace.root>/<host>/<owner>/<repo>` (for example, `github.com/example-org/demo` and `gitea.example.com/team/demo`), mirroring Git URLs 1-to-1 and eliminating name collisions across multiple Git hosts.
- **Decoupled Control Plane & Runtime**: Mounts a single parent workspaces directory and reuses project-level `.devcontainer/devcontainer.json` on demand (`devcontainer up` / `devcontainer exec`), with optional idle container reclamation and an isolated DinD sidecar Compose profile.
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
│   └── deployment-and-resources.md # Resource budgeting, Docker Compose (DinD) & systemd guide
├── internal/
│   ├── config/                     # External config loading, env overrides & startup validation
│   ├── mcp/                        # Official Go MCP SDK Streamable HTTP server & tool registry
│   ├── notify/                     # Optional SMTP email completion notifier (TLS/STARTTLS)
│   ├── runtime/                    # Direct / DevContainer executors, routing & idle reclamation
│   ├── security/                   # Cloudflare Access JWT auth, path guard & output redaction
│   ├── task/                       # Sync execution, background tasks, retention & log GC
│   └── workspace/                  # <host>/<owner>/<repo> discovery, file reading, rg search & Git status
├── Dockerfile                      # Multi-stage Alpine image (includes docker-cli & @devcontainers/cli)
├── docker-compose.example.yml      # Sanitized Docker Compose + optional DinD & cloudflared sidecars
├── config.example.yaml             # Sanitized configuration template
├── .env.example                    # Sanitized environment template for Compose
├── README.zh-CN.md                 # Simplified Chinese documentation
└── go.mod
```

## Quick Start (Docker Compose with `.devcontainer` Support)

```bash
cp .env.example .env
cp config.example.yaml config.yaml
# 1. In config.yaml: set server.listen_addr to "0.0.0.0:8080" and configure Cloudflare Access.
# 2. In .env: set WORKSPACE_MCP_HOST_WORKSPACES and uncomment DOCKER_HOST / DOCKER_TLS_VERIFY / DOCKER_CERT_PATH.
docker compose -f docker-compose.example.yml --profile dind up -d
```

See [docs/deployment-and-resources.md](docs/deployment-and-resources.md) for the full walkthrough (direct mode, DinD sidecar, Cloudflare Tunnel, verification commands, and host `systemd` deployment).

## Development & Release Workflow

1. **Issue-Driven Feature Branches**: Every feature starts with an Issue and is developed on a `feature/` (or `feature`-prefixed) branch cut from `master`.
2. **Feature-Only Test Workflow**: `.github/workflows/feature-test.yml` runs automatically **only on pushes to `feature`-prefixed branches** (and manual dispatch); merging into `master` does not re-trigger test runs.
3. **Release Automation**: Publishing a GitHub Release triggers cross-platform binary builds (`release.yml`) and multi-arch container publishing (`docker-release.yaml` to GHCR and optionally Docker Hub).
4. **Security Hygiene**: Never commit real `config.yaml`, `.env`, secrets, tokens, internal network topology, or personal local absolute paths.

For detailed design and deployment instructions, see [docs/architecture.md](docs/architecture.md) and [docs/deployment-and-resources.md](docs/deployment-and-resources.md).

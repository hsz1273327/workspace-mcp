# workspace-mcp

[English](README.md) | [简体中文](README.zh-CN.md)

A self-hosted control-plane Model Context Protocol (MCP) server written in Go for remote workspace engineering over Cloudflare Tunnel + Access or standard MCP OAuth 2.0.

## Core Capabilities

- **Canonical `<host>/<owner>/<repo>` Layout & Dot-Free Aliases**: Organizes all repositories under `<workspace.root>/<host>/<owner>/<repo>` (for example, `github.com/example-org/demo` and `gitea.example.com/team/demo`) and exposes deterministic dot-free workspace aliases (`ws_<repo>_<hash>`) so remote MCP hosts do not trigger URL/domain filters; supports zero-touch remote onboarding via structured URL-free `clone_repo` (with `background: true` for large repos).
- **Decoupled Control Plane & Runtime**: Mounts a single parent workspaces directory and reuses project-level `.devcontainer/devcontainer.json` on demand (`devcontainer up` / `devcontainer exec`) for `run_bash`/`start_bg`, while keeping `run_python` and `run_control_cli` on the control plane outside DevContainers; supports `devcontainer_control` (`status`/`rebuild`/`stop`), idle container reclamation (default `2h`, min `1h`), in-container orphan process cleanup, and a built-in isolated DinD sidecar Compose stack.
- **Multimodal Visual Inspection & Optional Shared Assets Inbox**: Always-registered `read_image` returns native MCP `ImageContent` (PNG/JPEG/WebP/GIF up to 5 MiB) for visual verification (such as headless UI or game screenshots); optionally configure `assets.inbox_dir` (and `assets.sync_url`) to conditionally register `list_inbox`, `import_asset`, and `sync_inbox` backed by a decoupled, cloud-provider-agnostic `rclone rcd` sidecar (`--profile assets-sync`) without bundling cloud CLIs or OAuth tokens into `workspace-mcp`.
- **Configuration Over Code**: All path mappings, host aliases, runtime routing policies, timeout/resource limits, asset inbox settings, email notifications, and authentication settings are injected via external YAML/JSON configuration and environment variables. Only sanitized templates (`config.example.yaml`, `docker-compose.example.yml`, `.env.example`) are committed.
- **Security First**: Production deployments enforce Cloudflare Access JWT validation and/or standard MCP OAuth 2.0 Protected Resource (`RFC 9728`, RS256/ES256, `allowed_emails`/`allowed_subjects` allowlists) plus `server.allowed_hosts` Host-header protection; all file and working-directory operations are strictly confined to configured workspace roots and allowlists; control-plane CLI execution (`run_control_cli`) is governed by configurable allowlist/denylist policies while `run_bash`/`start_bg` block direct `gh`/`tea` invocations; oversized command output is truncated with full logs persisted to disk and sensitive environment variables redacted.
- **Synchronous, Background & Async Wake-Up Lifecycle**: Supports bounded synchronous command execution (default `30s`, default hard cap `45s`), process-group-backed (`Setpgid`) background tasks with `wait_bg` and automatic ANSI/progress-bar cleaning, automatic retention/log cleanup, and optional SMTP completion email alerts with configurable subject prefixes to wake up remote agents.

## Repository Structure

```text
.
├── .devcontainer/
│   └── devcontainer.json           # Self-hosted Go 1.25 DevContainer for developing workspace-mcp
├── .github/workflows/
│   ├── feature-test.yml            # Vet, race tests, lint, compile & on-demand Docker check (feature* branches only)
│   ├── release.yml                 # Cross-platform binary build & GitHub Release asset upload
│   └── docker-release.yaml         # Multi-arch (amd64/arm64) container publish on Release
├── cmd/workspace-mcp/              # Server entrypoint, housekeeping loop & graceful shutdown
├── docs/
│   ├── architecture.md             # Architecture design, security model & tool reference (16 core + 3 optional inbox tools)
│   └── deployment-and-resources.md # Resource budgeting, Docker Compose (DinD/rclone), OAuth/CF Access & systemd guide
├── internal/
│   ├── config/                     # External config loading, env overrides & startup validation
│   ├── mcp/                        # Official Go MCP SDK Streamable HTTP server, Host allowlist & RFC 9728 metadata
│   ├── notify/                     # Optional SMTP email completion notifier (TLS/STARTTLS)
│   ├── runtime/                    # Direct / DevContainer executors, routing, control, orphan & idle cleanup
│   ├── security/                   # Cloudflare Access & OAuth 2.0 JWT auth, path/alias guard & output redaction/cleaning
│   ├── task/                       # Sync execution, clone_repo, devcontainer_control, run_control_cli & BG tasks
│   └── workspace/                  # <host>/<owner>/<repo> discovery, list_dir, file/image reading, assets inbox, rg search & Git status
├── Dockerfile                      # Multi-stage debian:bookworm-slim image (docker/buildx/compose, @devcontainers/cli, git, git-lfs, openssh-client, gh, tea, python3, ripgrep)
├── docker-compose.example.yml      # Sanitized Docker Compose (built-in DinD + optional cloudflared & rclone-sync sidecars)
├── config.example.yaml             # Sanitized configuration template
├── .env.example                    # Sanitized environment template for Compose
├── README.zh-CN.md                 # Simplified Chinese documentation
└── go.mod
```

## Quick Start

### Option 1: Docker Compose (Recommended — Built-In DinD Sidecar)

```bash
cp .env.example .env
cp config.example.yaml config.yaml
# 1. In config.yaml: set server.listen_addr to "0.0.0.0:8080", add your tunnel domain to server.allowed_hosts, and configure auth (Cloudflare Access or OAuth 2.0).
# 2. In .env: set WORKSPACE_MCP_HOST_WORKSPACES to your host workspaces directory.
docker compose -f docker-compose.example.yml up -d
```

### Option 2: Prebuilt Release Binary (Host Native)

```bash
# Download and extract the archive for your platform from GitHub Releases
cp config.example.yaml config.yaml
# Edit workspace.root and auth settings in config.yaml, then run:
./workspace-mcp -config ./config.yaml
```

See [docs/deployment-and-resources.md](docs/deployment-and-resources.md) for the full walkthrough (DinD sidecar, optional `rclone rcd` assets inbox sidecar, Cloudflare Tunnel/Access & OAuth 2.0 MCP client setup, verification commands, and host `systemd` deployment).

## Development & Release Workflow

1. **Issue-Driven Feature Branches**: Every feature starts with an Issue and is developed on a `feature/` (or `feature`-prefixed) branch cut from `master`.
2. **Feature-Only Test Workflow**: `.github/workflows/feature-test.yml` runs automatically **only on pushes to `feature`-prefixed branches** (and manual dispatch); merging into `master` does not re-trigger test runs.
3. **Release Automation**: Publishing a GitHub Release triggers cross-platform binary builds (`release.yml`) and multi-arch container publishing (`docker-release.yaml` to GHCR and optionally Docker Hub).
4. **Security Hygiene**: Never commit real `config.yaml`, `.env`, secrets, tokens, internal network topology, or personal local absolute paths.

For detailed design and deployment instructions, see [docs/architecture.md](docs/architecture.md) and [docs/deployment-and-resources.md](docs/deployment-and-resources.md).
